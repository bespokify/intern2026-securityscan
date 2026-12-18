# 3-Tier Real-World Benchmarks (Pinned & Reproducible)

Thư mục này chứa cấu hình Docker Compose **đã ghim cứng phiên bản (không dùng `:latest`)** và Ground Truth cho 3 ứng dụng mã nguồn mở thực tế:

| Target | Port | Pinned Image Tag | Matching Source Git Ref | Stack |
| :--- | :---: | :--- | :--- | :--- |
| **OWASP Juice Shop** | `:3000` | `bkimminich/juice-shop:v17.1.1` | tag `v17.1.1` | Node.js/Express + Angular SPA + SQLite/MarsDB |
| **OWASP PyGoat** | `:8000` | `pygoat/pygoat:v2.0.1` | tag `v2.0.1` (Django monolith — tránh lệch version v3 microservices) | Python/Django + SQLite/Jinja2 |
| **DVNA** | `:9090` | `appsecco/dvna:sqlite` (`mysql:5.7.44`) | branch `sqlite` (hoặc commit `master` khớp container) | Node.js/Express + SQLite/MySQL |

## 1. Dựng từng target bằng Docker Compose

```bash
docker compose -f test-targets/benchmarks/docker-compose.yml --profile juiceshop up -d
docker compose -f test-targets/benchmarks/docker-compose.yml --profile pygoat up -d
docker compose -f test-targets/benchmarks/docker-compose.yml --profile dvna up -d
```

Để tắt toàn bộ benchmark containers:

```bash
docker compose -f test-targets/benchmarks/docker-compose.yml --profile juiceshop --profile pygoat --profile dvna down
```

## 2. Clone đúng phiên bản mã nguồn cho Whitebox / Graybox

```bash
mkdir -p ../benchmark-sources
git clone --depth 1 --branch v17.1.1 https://github.com/juice-shop/juice-shop.git ../benchmark-sources/juice-shop
git clone --depth 1 --branch v2.0.1 https://github.com/adeyosemanputra/pygoat.git ../benchmark-sources/pygoat
git clone --depth 1 --branch sqlite https://github.com/appsecco/dvna.git ../benchmark-sources/dvna
```

Ghi lại commit SHA thực tế trước khi chạy benchmark để đối chiếu tái lập:

```bash
for d in juice-shop pygoat dvna; do echo "$d: $(git -C ../benchmark-sources/$d rev-parse HEAD)"; done
```

## 3. Chạy đánh giá từ Kali

- **Tier 2 — Whitebox + Blackbox (M2 / Canary):**
  ```bash
  ./scripts/kali-test.sh benchmark juiceshop --mode both --source-dir ../benchmark-sources/juice-shop
  ./scripts/kali-test.sh benchmark pygoat --mode both --source-dir ../benchmark-sources/pygoat
  ./scripts/kali-test.sh benchmark dvna --mode both --source-dir ../benchmark-sources/dvna
  ```
- **Tier 2 — Live Module 3 Confirmed (`sqlmap` / `dalfox` / `UNAUTH_ACCESS_CHECK`):**
  ```bash
  .venv/bin/python scripts/eval_m3_benchmarks.py --host 192.168.137.1 --targets juiceshop,pygoat,dvna
  ```
- **Tier 3 — Clean Production Open-Source Repo FP Audit (Mục tiêu: `0 CRITICAL/HIGH FP`):**
  ```bash
  .venv/bin/python scripts/eval_tier3_clean_repos.py --repos fastapi-template=/path/to/full-stack-fastapi-template realworld-express=/path/to/realworld-express
  ```
- **Chạy trọn bộ 3 tầng 1 lệnh (Tier 2 Whitebox/Blackbox + Live M3 11 cases + Tier 3 + Milestone Report):**
  ```bash
  TIER3_REPOS="fastapi-template=/tmp/tier3-repos/fastapi-template realworld-express=/tmp/tier3-repos/realworld-express" \
    ./scripts/kali-test.sh benchmark-all
  ```
- **Tổng hợp báo cáo Milestone 3 Tầng:**
  ```bash
  ./scripts/kali-test.sh milestone-report
  ```
