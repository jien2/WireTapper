#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

echo "[1/6] Updating Termux packages..."
pkg update -y && pkg upgrade -y

echo "[2/6] Installing system dependencies..."
pkg install -y python git clang libjpeg-turbo libpng libffi openssl

echo "[3/6] Creating Python virtual environment..."
python -m venv .venv
source .venv/bin/activate

echo "[4/6] Installing Python dependencies..."
pip install --upgrade pip wheel
pip install -r WireTapper.txt

echo "[5/6] Preparing .env configuration..."
if [ ! -f .env ]; then
  cat > .env <<'ENV'
WIGLE_API_NAME=your_wigle_api_name
WIGLE_API_TOKEN=your_wigle_api_token
OPENCELLID_API_KEY=your_opencellid_api_key
SHODAN_API_KEY=your_shodan_api_key
SHODAN_ENABLED=1
CENSYS_ENABLED=0
NETLAS_ENABLED=0
FOFA_ENABLED=0
CENSYS_API_ID=your_censys_api_id
CENSYS_API_SECRET=your_censys_api_secret
NETLAS_API_KEY=your_netlas_api_key
FOFA_EMAIL=your_fofa_email
FOFA_API_KEY=your_fofa_api_key
ENV
fi

echo "[6/6] Done."
echo "Run: source .venv/bin/activate && python app-env.py"
echo "Open: http://127.0.0.1:8080/map-w"
