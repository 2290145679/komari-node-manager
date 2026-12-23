#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TW_BIN="${TW_BIN:-/tmp/twbuild/node_modules/.bin/tailwindcss}"

if [ ! -x "$TW_BIN" ]; then
  echo "Installing tailwindcss@3.4.17 into /tmp/twbuild..."
  mkdir -p /tmp/twbuild
  (cd /tmp/twbuild && npm init -y >/dev/null 2>&1 && npm install --no-audit --no-fund tailwindcss@3.4.17 >/dev/null 2>&1)
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/input.css" <<'EOF'
@tailwind base;
@tailwind components;
@tailwind utilities;
EOF

cat > "$TMP_DIR/admin.tailwind.config.js" <<EOF
module.exports = {
  darkMode: 'class',
  content: ['${REPO_ROOT}/admin-spa/index.html'],
  theme: {
    extend: {
      screens: {
        '3xl': '1920px',
        '4xl': '2560px'
      },
      colors: {
        zinc: {
          850: '#202024'
        },
        macaron: {
          purple: '#EDE9FE',
          'purple-dark': '#7C3AED',
          mint: '#D1FAE5',
          'mint-dark': '#059669',
          peach: '#FEF3C7',
          'peach-dark': '#D97706',
          blue: '#DBEAFE',
          'blue-dark': '#2563EB',
          pink: '#FCE7F3',
          'pink-dark': '#DB2777',
          rose: '#FFE4E6',
          'rose-dark': '#E11D48',
          lavender: '#F5F3FF',
          slate: '#F8FAFC'
        }
      },
      fontFamily: {
        sans: ['-apple-system', 'BlinkMacSystemFont', '"PingFang SC"', '"Hiragino Sans GB"', '"Microsoft YaHei"', 'Roboto', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace']
      },
      boxShadow: {
        'bento': '0 2px 14px rgba(0, 0, 0, 0.04), 0 1px 2px rgba(0, 0, 0, 0.02)',
        'bento-hover': '0 12px 28px rgba(0, 0, 0, 0.08), 0 2px 4px rgba(0, 0, 0, 0.04)',
        'dock': '0 10px 30px -5px rgba(0, 0, 0, 0.12), 0 4px 10px -2px rgba(0, 0, 0, 0.04)'
      }
    }
  }
};
EOF

cat > "$TMP_DIR/user.tailwind.config.js" <<EOF
module.exports = {
  darkMode: 'class',
  content: ['${REPO_ROOT}/user-portal/index.html'],
  theme: {
    extend: {
      colors: {
        macaron: {
          pink: '#FFF0F5',
          mint: '#E8F5E9',
          lavender: '#F3E5F5',
          peach: '#FFF3E0',
          blue: '#E1F5FE'
        }
      }
    }
  }
};
EOF

"$TW_BIN" -c "$TMP_DIR/admin.tailwind.config.js" -i "$TMP_DIR/input.css" -o "${REPO_ROOT}/user-portal/assets/admin-tailwind.min.css" --minify
"$TW_BIN" -c "$TMP_DIR/user.tailwind.config.js" -i "$TMP_DIR/input.css" -o "${REPO_ROOT}/user-portal/assets/user-tailwind.min.css" --minify

ls -lh "${REPO_ROOT}/user-portal/assets/admin-tailwind.min.css" "${REPO_ROOT}/user-portal/assets/user-tailwind.min.css"
