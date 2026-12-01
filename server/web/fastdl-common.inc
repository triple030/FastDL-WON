# Shared server{} directives for FastDL-WON (included by fastdl.conf and fastdl-tls.conf).
root /usr/share/nginx/html;

server_tokens off;
autoindex off;
sendfile on;
tcp_nopush on;
# the web root is the only thing visible in the container; inside a tree no symlink is followed
# (the tree itself is a symlink to its generation directory)
disable_symlinks on from=$document_root/$fastdl_tree;

# requests are a short GET without body; anything larger is refused early
client_max_body_size 1k;
client_body_buffer_size 1k;
client_header_buffer_size 1k;
large_client_header_buffers 2 1k;
client_header_timeout 10s;
client_body_timeout 10s;
send_timeout 20s;
keepalive_timeout 15s;
keepalive_requests 1000;
reset_timedout_connection on;
# the client never sends Range; one range keeps resuming possible without multipart amplification
max_ranges 1;

# One plugin uses one keep-alive connection and fetches files one after another; 8 connections and a
# burst of 200 requests leave room for several players behind one NAT address.
limit_conn fastdl_conn 8;
limit_req zone=fastdl_req burst=200 nodelay;
# Bandwidth: limit_rate is per connection, so one IP gets at most 8 x 2 MB/s (~130 Mbit/s); size both to
# the uplink the game servers share. The client gives up below 64 KB/s and spends at most 40 s per
# connection attempt on HTTP: 2 MB/s still fits a 64 MB map into one attempt.
limit_rate 2m;
limit_conn_status 429;
limit_req_status 429;

types { }
default_type application/octet-stream;
charset off;
add_header X-Content-Type-Options nosniff always;
add_header Content-Security-Policy "default-src 'none'; sandbox" always;
# the client verifies every file against the manifest; revalidation keeps proxies from serving a
# stale manifest (or a file of an older generation) after the tree was rebuilt
add_header Cache-Control "no-cache" always;

access_log /var/log/nginx/access.log fastdl_main if=$fastdl_reject;
access_log /var/log/fastdl/access.log fastdl_dash if=$fastdl_client buffer=4k flush=5s;

if ($request_method !~ ^(GET|HEAD)$) { return 405; }
if ($fastdl_client = 0) { return 404; }

# Dot-paths first (generation dirs, .<tree>.skipped, .<tree>.lock); allowed locations mirror client/core.c.
location ~ /\. { return 404; }
location ~* ^/[^/]+/[^/]+\.wad$ { try_files $uri =404; }
location ~* ^/[^/]+/maps/[^/]+\.(bsp|res|txt)$ { try_files $uri =404; }
location ~* ^/[^/]+/models/.+\.(mdl|bmp)$ { try_files $uri =404; }
location ~* ^/[^/]+/sound/.+\.(wav|mp3)$ { try_files $uri =404; }
location ~* ^/[^/]+/media/.+\.mp3$ { try_files $uri =404; }
location ~* ^/[^/]+/sprites/.+\.(spr|txt)$ { try_files $uri =404; }
location ~* ^/[^/]+/gfx/.+\.(tga|bmp)$ { try_files $uri =404; }
location ~* ^/[^/]+/overviews/[^/]+\.(bmp|tga|txt)$ { try_files $uri =404; }
location ~ ^/[^/]+/fastdl\.manifest$ { try_files $uri =404; }
location / { return 404; }
