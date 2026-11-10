server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name landing.example.com promo.example.com;

    ssl_certificate /etc/letsencrypt/live/landing.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/landing.example.com/privkey.pem;
    include /etc/letsencrypt/options-ssl-nginx.conf;

    location / {
        proxy_pass http://127.0.0.1:3100;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
