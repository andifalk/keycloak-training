
#!/bin/sh
set -eu

MARKER=/var/lib/samba/.training-seeded

if [ -f "$MARKER" ]; then
    echo "Training data already initialized."
    exit 0
fi

echo "Waiting for AD provisioning..."

READY=0

sleep 10

for i in $(seq 1 90); do
    if samba-tool user show alice >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 5
done

if [ "$READY" -ne 1 ]; then
    echo "ERROR: Alice was not provisioned."
    exit 1
fi

for i in $(seq 1 90); do
    if samba-tool user show eve >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 5
done

if [ "$READY" -ne 1 ]; then
    echo "ERROR: Eve was not provisioned."
    exit 1
fi

echo "Configuring password policy..."

samba-tool domain passwordsettings set \
    --complexity=on \
    --min-pwd-length=12 \
    --history-length=5 \
    --min-pwd-age=0 \
    --max-pwd-age=90

echo "Setting Alice's initial password state..."

samba-tool user setpassword alice \
    --newpassword='Welcome2026!Alice' \
    --must-change-at-next-login

echo "Disabling Eve..."

samba-tool user disable eve

echo "Setting mail adresses..."

samba-tool user rename alice \
  --mail-address="alice@corp.test"

samba-tool user rename bob \
  --mail-address="bob@corp.test"

samba-tool user rename charlie \
  --mail-address="charlie@corp.test"

samba-tool user rename diana \
  --mail-address="diana@corp.test"

samba-tool user rename eve \
  --mail-address="eve@corp.test"

touch "$MARKER"

echo "Training initialization completed."
