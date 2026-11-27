//! Website grouping by config block: aliases under their main domain, separate blocks stay separate.

use crate::collect::sitegroup::{group, redirect_kind, Kind};
use crate::collect::{caddy, sites};

/// "domain>primary" for every merged row, sorted by domain.
fn groups(blocks: Vec<crate::collect::sitegroup::Block>) -> Vec<String> {
    sites::merge(group(blocks)).iter().map(|s| format!("{}>{}", s.domain, s.primary.clone().unwrap_or_default())).collect()
}

#[test]
fn redirect_targets() {
    assert_eq!(redirect_kind("https://kamatrucks.ru$request_uri"), Kind::Redirect("kamatrucks.ru".into()));
    assert_eq!(redirect_kind("https://Kamatrucks.ru/"), Kind::Redirect("kamatrucks.ru".into()));
    assert_eq!(redirect_kind("https://b.com{uri}"), Kind::Redirect("b.com".into()));
    assert_eq!(redirect_kind("https://$host$request_uri"), Kind::SelfRedirect);
    assert_eq!(redirect_kind("https://{host}{uri}"), Kind::SelfRedirect);
    assert_eq!(redirect_kind("https://%{HTTP_HOST}%{REQUEST_URI}"), Kind::SelfRedirect);
    assert_eq!(redirect_kind("/maintenance.html"), Kind::SelfRedirect);
}

#[test]
fn nginx_aliases_redirects_and_own_blocks() {
    let conf = r#"
http {
    # certbot-style :80 block listing every name: must not glue separate sites together
    server {
        if ($host = www.kamatrucks.ru) { return 301 https://$host$request_uri; }
        listen 80;
        server_name kamatrucks.ru www.kamatrucks.ru 2026.kamatrucks.ru;
        return 404;
    }
    server {
        listen 443 ssl http2;
        server_name kamatrucks.ru www.kamatrucks.ru;
        root /var/www/kamatrucks;
        location / { try_files $uri /index.php; }
    }
    server {
        listen 443 ssl;
        server_name www1.kamatrucks.ru;
        return 301 https://kamatrucks.ru$request_uri;
    }
    server {
        listen 443 ssl;
        server_name 2026.kamatrucks.ru;
        location /.well-known/acme-challenge/ { root /var/www/acme; }
        location / { proxy_pass http://127.0.0.1:3000; }
    }
    # Old brand redirecting to the main site: an alias of it, not the main name.
    server {
        listen 443 ssl;
        server_name old.ru;
        location /.well-known/acme-challenge/ { root /var/www/acme; }
        location / { return 301 https://kamatrucks.ru$request_uri; }
    }
    # Redirect to a domain hosted elsewhere: its own group.
    server { listen 80; server_name promo.example.org; return 302 https://shop.example.net/promo; }
    # location / redirect but other content: a content block.
    server { listen 80; server_name blog.example.org; location /app { proxy_pass http://app; } location / { return 301 https://x.example.net; } }
}"#;
    assert_eq!(
        groups(sites::nginx_blocks(conf)),
        vec![
            "2026.kamatrucks.ru>2026.kamatrucks.ru",
            "blog.example.org>blog.example.org",
            "kamatrucks.ru>kamatrucks.ru",
            "old.ru>kamatrucks.ru",
            "promo.example.org>promo.example.org",
            "www.kamatrucks.ru>kamatrucks.ru",
            "www1.kamatrucks.ru>kamatrucks.ru",
        ]
    );
}

#[test]
fn self_redirect_only_names_group_among_themselves() {
    // Only a :80 block, nothing serves the names: they still form one group.
    let conf = "server { listen 80; server_name a.example.com www.a.example.com; return 301 https://$host$request_uri; }";
    assert_eq!(groups(sites::nginx_blocks(conf)), vec!["a.example.com>a.example.com", "www.a.example.com>a.example.com"]);
}

#[test]
fn apache_vhosts() {
    let conf = r#"
<VirtualHost *:80>
    ServerName shop.example.com
    ServerAlias www.shop.example.com
    RewriteEngine on
    RewriteCond %{SERVER_NAME} =shop.example.com
    RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]
</VirtualHost>
<VirtualHost *:443>
    ServerName shop.example.com
    ServerAlias www.shop.example.com
    DocumentRoot /var/www/shop
    SSLEngine on
</VirtualHost>
<VirtualHost *:443>
    ServerName shop-old.example.com
    Redirect permanent / https://shop.example.com/
</VirtualHost>
<VirtualHost *:443>
    ServerName api.example.com
    ProxyPass / http://127.0.0.1:8080/
</VirtualHost>"#;
    assert_eq!(
        groups(sites::apache_blocks(conf)),
        vec![
            "api.example.com>api.example.com",
            "shop-old.example.com>shop.example.com",
            "shop.example.com>shop.example.com",
            "www.shop.example.com>shop.example.com",
        ]
    );
}

#[test]
fn caddy_blocks() {
    let text = r#"
(common) {
    encode gzip
}
kamatrucks.ru, www.kamatrucks.ru {
    import common
    reverse_proxy app:3000
}
www1.kamatrucks.ru {
    redir https://kamatrucks.ru{uri} permanent
}
2026.kamatrucks.ru {
    redir /old https://kamatrucks.ru/new
    reverse_proxy app2:3000
}
legacy.kamatrucks.ru {
    @api path /api/*
    redir @api https://kamatrucks.ru{uri}
    root * /srv/legacy
    file_server
}"#;
    let (blocks, _) = caddy::parse_blocks(text);
    assert_eq!(
        groups(blocks),
        vec![
            "2026.kamatrucks.ru>2026.kamatrucks.ru",
            "kamatrucks.ru>kamatrucks.ru",
            "legacy.kamatrucks.ru>legacy.kamatrucks.ru",
            "www.kamatrucks.ru>kamatrucks.ru",
            "www1.kamatrucks.ru>kamatrucks.ru",
        ]
    );
}

#[test]
fn across_servers_and_primary_rank() {
    // nginx and Caddy both list one name: one group. Fewest labels wins, then shortest.
    let mut blocks = sites::nginx_blocks("server { listen 443 ssl; server_name www.b.example.com b.example.com; root /x; }");
    blocks.extend(caddy::parse_blocks("b.example.com, cdn.b.example.com {\n reverse_proxy x\n}").0);
    assert_eq!(
        groups(blocks),
        vec!["b.example.com>b.example.com", "cdn.b.example.com>b.example.com", "www.b.example.com>b.example.com"]
    );
}

#[test]
fn cloudpanel_two_tier_front_and_backend() {
    // Server 6 (2026-11-27): the :443 front block lists 2026.kamatrucks.ru, but the :8080 backend block does
    // not, so nginx serves it from the default :8080 block (another site). It must be a main name.
    let conf = r#"
server { listen 443 ssl; server_name www.kamatrucks.ru; return 301 https://kamatrucks.ru$request_uri; }
server {
  listen 80; listen [::]:80; listen 443 ssl; listen [::]:443 ssl;
  server_name kamatrucks.ru 2026.kamatrucks.ru www1.kamatrucks.ru;
  location ~ /.well-known { allow all; }
  location / { proxy_pass http://127.0.0.1:8080; }
}
server { listen 8080; listen [::]:8080; server_name kamatrucks.ru www1.kamatrucks.ru; root /home/k/htdocs; }
server { listen 443 ssl; server_name 3d.example.ru; location / { proxy_pass http://127.0.0.1:8080; } }
server { listen 8080; server_name 3d.example.ru; root /home/3d/htdocs; }
# Proxy to a local app that is not an nginx block: names stay together.
server { listen 443 ssl; server_name app.example.ru www.app.example.ru; location / { proxy_pass http://127.0.0.1:3000; } }
"#;
    assert_eq!(
        groups(sites::nginx_blocks(conf)),
        vec![
            "2026.kamatrucks.ru>2026.kamatrucks.ru",
            "3d.example.ru>3d.example.ru",
            "app.example.ru>app.example.ru",
            "kamatrucks.ru>kamatrucks.ru",
            "www.app.example.ru>app.example.ru",
            "www.kamatrucks.ru>kamatrucks.ru",
            "www1.kamatrucks.ru>kamatrucks.ru",
        ]
    );
}
