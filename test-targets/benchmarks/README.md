# Stage 10 — Real-World OWASP A05:2025 Benchmarks

Thư mục này chứa cấu hình Docker Compose và Ground Truth A05:2025 cho 3 ứng dụng mã nguồn mở thực tế:

1. **OWASP Juice Shop** (`:3000`, JS/TS + Angular SPA + SQLite/MarsDB)
2. **OWASP PyGoat** (`:8000`, Python/Django + SQLite/Jinja2)
3. **DVNA** (`:9090`, Node.js/Express + MySQL/Sequelize)

## 1. Dựng từng target bằng Docker Compose

Chạy từ thư mục gốc repo (trên Windows hoặc trực tiếp trên Kali nếu có Docker):

```bash
# OWASP Juice Shop (:3000)
docker compose -f test-targets/benchmarks/docker-compose.yml --profile juiceshop up -d

# OWASP PyGoat (:8000)
docker compose -f test-targets/benchmarks/docker-compose.yml --profile pygoat up -d

# DVNA (:9090)
docker compose -f test-targets/benchmarks/docker-compose.yml --profile dvna up -d
```

Để tắt toàn bộ benchmark containers:

```bash
docker compose -f test-targets/benchmarks/docker-compose.yml --profile juiceshop --profile pygoat --profile dvna down
```

## 2. Clone mã nguồn phục vụ đánh giá Whitebox / Graybox

Clone vào thư mục ngoài repo (ví dụ `../benchmark-sources/`) để không làm phình repo chính:

```bash
mkdir -p ../benchmark-sources
git clone --depth 1 https://github.com/juice-shop/juice-shop.git ../benchmark-sources/juice-shop
git clone --depth 1 https://github.com/adeyosemanputra/pygoat.git ../benchmark-sources/pygoat
git clone --depth 1 https://github.com/appsecco/dvna.git ../benchmark-sources/dvna
```

## 3. Chạy đánh giá từ Kali

- **Chế độ Blackbox (không cần source code):**
  ```bash
  ./scripts/kali-test.sh benchmark juiceshop --mode blackbox
  ./scripts/kali-test.sh benchmark pygoat --mode blackbox
  ./scripts/kali-test.sh benchmark dvna --mode blackbox
  ```
- **Chế độ Whitebox + Blackbox (`--mode both`):**
  ```bash
  ./scripts/kali-test.sh benchmark juiceshop --mode both --source-dir ../benchmark-sources/juice-shop
  ./scripts/kali-test.sh benchmark pygoat --mode both --source-dir ../benchmark-sources/pygoat
  ./scripts/kali-test.sh benchmark dvna --mode both --source-dir ../benchmark-sources/dvna
  ```
- **Tổng hợp báo cáo Milestone:**
  ```bash
  ./scripts/kali-test.sh milestone-report
  ```
