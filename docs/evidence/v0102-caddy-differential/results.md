| Case | Request | Caddy | EQProxy | Equal |
|---|---|---|---|---|
| handle_api | /api/x Host any.example | 200  B:/api/x | 200  B:/api/x | yes |
| handle_app | /app/x Host any.example | 200  C:/app/x | 200  C:/app/x | yes |
| redirect_308 | /old Host any.example | 308 /new  | 308 /new  | yes |
| fallback | /other Host any.example | 200  A:/other | 200  A:/other | yes |
| map_vip | /x Host vip.example.com | 200  B:/x | 200  B:/x | yes |
| map_free | /x Host other.example.com | 200  A:/x | 200  A:/x | yes |
| header | /x Host any.example | 200  A:/x | 200  A:/x | yes |
| rewrite_exact | /old Host any.example | 200  D:/new | 200  D:/new | yes |
| rewrite_prefix | /old/x Host any.example | 200  D:/old/x | 200  D:/new/x | **NO** |
