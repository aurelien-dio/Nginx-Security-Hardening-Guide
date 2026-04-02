# Nginx Security Hardening Guide

## Comprehensive checklist to secure your Nginx configuration

This guide provides a step-by-step process to harden your Nginx web server configuration. Each section covers a specific vulnerability, explains why it matters, and provides the exact fix with verification commands.

## Table of Contents

- [1. Adding a Catch-All Server Block (default_server)](#1-adding-a-catch-all-server-block-default_server)
- [2. Blocking Dotfiles (.git, .env, .DS_Store)](#2-blocking-dotfiles-git-env-ds_store)
- [3. Preventing Origin IP Leaks](#3-preventing-origin-ip-leaks)
- [4. Hiding Nginx Version (server_tokens)](#4-hiding-nginx-version-server_tokens)
- [5. Adding Security Headers](#5-adding-security-headers)
- [6. Blocking Sensitive File Extensions (.db, .log, .bak)](#6-blocking-sensitive-file-extensions-db-log-bak)
- [7. Enabling Rate Limiting](#7-enabling-rate-limiting)
- [8. Restricting HTTP Methods](#8-restricting-http-methods)
- [9. Limiting Request Body Size](#9-limiting-request-body-size)
- [10. Enforcing Modern TLS Protocols](#10-enforcing-modern-tls-protocols)
- [Checklist](#checklist)
- [Useful Commands](#useful-commands)

## 1. Adding a Catch-All Server Block (default_server)

When Nginx has no `default_server` block, the first virtual host loaded (alphabetical order) becomes the implicit fallback. Any request with an unknown `Host` header receives your site's content.

This allows anyone to point a domain to your server's IP address and serve your content under their domain. Search engines will see duplicate content on two domains and may deindex your original pages.

Create a file `/etc/nginx/sites-available/00-catch-all` (the `00-` prefix ensures it loads first):

```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 444;
}

server {
    listen 443 default_server ssl;
    listen [::]:443 default_server ssl;
    ssl_reject_handshake on;
    server_name _;
}
```

- Port 80: returns `444` (Nginx closes the connection with no response)
- Port 443: `ssl_reject_handshake on` rejects the TLS handshake before serving any content (requires Nginx ≥ 1.19.4)
- `server_name _` matches everything not claimed by another virtual host

Enable with:

```bash
sudo ln -sf /etc/nginx/sites-available/00-catch-all /etc/nginx/sites-enabled/00-catch-all
```

> ⚠️ **IMPORTANT**: Make sure your site's virtual host does NOT contain `default_server` in its `listen` directives, and has an explicit `server_name yourdomain.com;`.

Verify:

```bash
# Should close connection (curl returns 000)
curl -v -H "Host: unknown-domain.xyz" http://<SERVER_IP>

# Should also fail (TLS rejection)
curl -v -H "Host: unknown-domain.xyz" https://<SERVER_IP> --insecure

# Your real domain should work normally
curl -I -H "Host: yourdomain.com" http://<SERVER_IP>
```

## 2. Blocking Dotfiles (.git, .env, .DS_Store)

The common directive `try_files $uri $uri/ /index.html` serves any file that exists on disk. If the `.git/` directory is in the document root, Nginx serves it like any other static file. This allows anyone to reconstruct your entire source code, commit history, and potentially extract API keys or credentials.

Files at risk:

| File | What It Exposes |
|------|----------------|
| `.git/config` | Remote repo URL, username, branches |
| `.git/index` | Complete list of all project files |
| `.git/logs/HEAD` | Commit history (messages, hashes, dates) |
| `.git/objects/` | Actual file contents (source code) |
| `.env` | API keys, secrets, passwords |
| `.DS_Store` | Directory structure (macOS) |
| `.gitignore` | List of sensitive files excluded from the repo |

Add these rules **in every `server` block** that serves static files, **before** other `location` rules:

```nginx
# Let's Encrypt ACME challenge exception — MUST come before the dotfile block
location ^~ /.well-known/ {
    allow all;
}

# Block access to all dotfiles
location ~ /\. {
    deny all;
    return 404;
}
```

> ⚠️ **IMPORTANT**: The `^~` prefix gives priority to `/.well-known/` over the regex `~ /\.`. Without this exception, Let's Encrypt certificate renewal (Certbot webroot plugin) will break because the ACME challenge uses the path `/.well-known/acme-challenge/`.

Verify:

```bash
# All should return 404
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/.git/config
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/.env
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/.DS_Store
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/.gitignore

# Site should work normally
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/
```

> **Note**: Setting `autoindex off` (disabled by default) is **not enough**. It prevents directory listing, but an attacker who knows Git object hashes (extracted from `.git/logs/HEAD` or `.git/packed-refs`) can download individual objects without needing directory listing.

## 3. Preventing Origin IP Leaks

Even behind Cloudflare, the origin IP can leak through several vectors, allowing an attacker to bypass DDoS protection and target the server directly.

| Vector | Risk |
|--------|------|
| **CORS headers** | `Access-Control-Allow-Origin` can contain the IP if it's in `ALLOWED_ORIGINS` |
| **Emails** | URLs in emails (magic links, etc.) can contain the server IP |
| **Scanners (Censys/Shodan)** | Scan all IPv4 addresses and index TLS certificates + content |
| **Response headers** | Some configs add the IP in `X-Served-By` or `Server` headers |

How to prevent it:

- Never put IP addresses in config files (`ALLOWED_ORIGINS`, `BASE_URL`, etc.) — always use the domain name
- The catch-all (section 1) prevents scanners from associating the certificate/content with an IP
- Check your response headers: `curl -I https://yourdomain.com`

## 4. Hiding Nginx Version (server_tokens)

By default, Nginx displays its version in response headers (`Server: nginx/1.24.0`) and on error pages. This gives attackers the exact version to search for known vulnerabilities.

In `/etc/nginx/nginx.conf`, inside the `http` block:

```nginx
server_tokens off;
```

## 5. Adding Security Headers

Without security headers, the browser has no instructions to protect against certain client-side attacks.

| Header | Value | Protection |
|--------|-------|------------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Forces HTTPS for 1 year, prevents downgrade attacks |
| `X-Frame-Options` | `DENY` | Prevents iframe embedding (clickjacking) |
| `X-Content-Type-Options` | `nosniff` | Prevents MIME type sniffing |
| `X-XSS-Protection` | `1; mode=block` | Enables XSS filter in older browsers |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Limits Referer information sent to third parties |

Add in every `server` block that serves content (before `location` blocks):

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

> ⚠️ **Note on HSTS**: Once active, browsers will refuse to connect via HTTP for the duration of `max-age` (1 year). Make sure HTTPS is working correctly before enabling. The `includeSubDomains` flag also applies to subdomains.

The `always` keyword ensures headers are sent even on error responses (404, 500, etc.).

Verify:

```bash
curl -s -I https://yourdomain.com/ | grep -iE 'strict-transport|x-frame|x-content|x-xss|referrer'
```

## 6. Blocking Sensitive File Extensions (.db, .log, .bak)

Blocking dotfiles (section 2) doesn't cover files with sensitive extensions like SQLite databases, log files, or backups.

Add in every `server` block, after the dotfile rule:

```nginx
location ~* \.(db|sqlite|sql|log|bak|old|swp)$ {
    deny all;
    return 404;
}
```

Verify:

```bash
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/data/base.db
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/error.log
```

## 7. Enabling Rate Limiting

Without rate limiting, bots can hammer your server without restriction, consuming resources and potentially brute-forcing API endpoints.

Add a global zone in the `http` block of `nginx.conf`:

```nginx
limit_req_zone $binary_remote_addr zone=global:10m rate=10r/s;
```

Then in every `server` block:

```nginx
limit_req zone=global burst=20 nodelay;
```

This limits each IP to 10 requests/second with an allowed burst of 20. API endpoints can have their own more specific zones (per `location`) that take precedence.

## 8. Restricting HTTP Methods

By default, Nginx accepts all HTTP methods (GET, POST, PUT, DELETE, TRACE, PATCH, etc.). If your application only handles GET and POST, other methods have no reason to be accepted. TRACE in particular can be used for cross-site tracing attacks.

Add in every `server` block:

```nginx
if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) {
    return 405;
}
```

- `GET` and `HEAD`: reading pages and assets
- `POST`: API calls
- `OPTIONS`: CORS preflight (required for cross-origin API calls)

Verify:

```bash
# Should return 405
curl -s -o /dev/null -w "%{http_code}" -X DELETE https://yourdomain.com/
curl -s -o /dev/null -w "%{http_code}" -X PUT https://yourdomain.com/

# Should work normally
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/
```

## 9. Limiting Request Body Size

By default, Nginx accepts request bodies up to 1 MB. If your application only receives lightweight JSON (no file uploads), an attacker can send oversized requests to consume memory and bandwidth.

Add in every `server` block:

```nginx
client_max_body_size 100k;
```

Nginx will return `413 Request Entity Too Large` for any request exceeding 100 KB. Adjust if your application accepts file uploads.

## 10. Enforcing Modern TLS Protocols

TLS 1.0 and 1.1 are deprecated and have known vulnerabilities (BEAST, POODLE). Even behind Cloudflare, if someone accesses the server IP directly, they could negotiate a connection with these old protocols.

In `/etc/nginx/nginx.conf`, inside the `http` block:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers on;
```

Verify:

```bash
# Should fail (TLS 1.1 refused)
curl --tlsv1.1 --tls-max 1.1 https://yourdomain.com/ 2>&1 | head -5

# Should work (TLS 1.2)
curl --tlsv1.2 https://yourdomain.com/ -s -o /dev/null -w "%{http_code}"
```

## Checklist

```
[ ] Catch-all default_server on ports 80 and 443
[ ] ACME exception: location ^~ /.well-known/ { allow all; }  (BEFORE the dotfile rule)
[ ] Block dotfiles: location ~ /\. { deny all; return 404; }
[ ] Block by extension: location ~* \.(db|sqlite|sql|log|bak|old|swp)$ { deny all; }
[ ] server_tokens off in nginx.conf
[ ] ssl_protocols TLSv1.2 TLSv1.3 in nginx.conf
[ ] HSTS: Strict-Transport-Security "max-age=31536000; includeSubDomains"
[ ] Security headers (X-Frame-Options, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy)
[ ] Global rate limiting: limit_req_zone + limit_req in every server block
[ ] Restrict HTTP methods: if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) { return 405; }
[ ] client_max_body_size adjusted to application needs
[ ] No server IP in config files (.env, CORS, emails)
[ ] Swagger/OpenAPI disabled in production
[ ] Debug/admin endpoints protected or removed
```

## Useful Commands

```bash
# Test config before reloading
sudo nginx -t

# Reload without downtime
sudo systemctl reload nginx

# Search for suspicious 200 responses to sensitive files in logs
sudo grep '\.git' /var/log/nginx/access.log | grep '" 200 '
sudo grep '\.env' /var/log/nginx/access.log | grep '" 200 '

# Verify everything is blocked
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/.git/config
curl -s -o /dev/null -w "%{http_code}" https://yourdomain.com/.env
```

## License

This guide is provided as-is for educational purposes. Feel free to adapt it to your own infrastructure.
