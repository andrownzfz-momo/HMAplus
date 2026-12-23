#!/system/bin/sh
# Prepare the target list directory. Executed by KernelSU as root at post-fs-data.

MODDIR=${0%/*}
CONF=/data/adb/hma-hide

mkdir -p "$CONF"
chmod 755 "$CONF"

if [ ! -f "$CONF/targets.txt" ]; then
  cat > "$CONF/targets.txt" <<'EOF'
# One package name per line. These apps will not see su, /data/adb or root props.
# Remove every line to hide from all apps; comment with '#'.
com.citiccard.mobilebank
com.chinamworld.main
com.android.bankabc
com.ecitic.bank.mobile
com.iss.rizhaobank
com.unionpay
com.unionpay.tsmservice.mi
com.xiaomi.payment
com.miui.nextpay
com.eg.android.AlipayGphone
com.paypal.android.p2pmobile
EOF
  chmod 600 "$CONF/targets.txt"
fi
