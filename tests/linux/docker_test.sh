#!/bin/sh
set -eu

mihomo_apk=$(CDPATH= cd -- "$(dirname "$1")" && pwd)/$(basename "$1")
tailnet_bin=$(CDPATH= cd -- "$(dirname "$2")" && pwd)/$(basename "$2")
config_json=$(CDPATH= cd -- "$(dirname "$3")" && pwd)/$(basename "$3")
capture_json=$(CDPATH= cd -- "$(dirname "$4")" && pwd)/$(basename "$4")
capture_py=$(CDPATH= cd -- "$(dirname "$5")" && pwd)/$(basename "$5")
dockerfile=$(CDPATH= cd -- "$(dirname "$6")" && pwd)/$(basename "$6")

work=${TEST_TMPDIR:-$(mktemp -d)}
mkdir -p "$work/test" "$work/scripts" "$work/docker"
cp "$mihomo_apk" "$work/test/mihomo.apk"
cp "$tailnet_bin" "$work/test/native.test"
cp "$config_json" "$work/test/config.json"
cp "$capture_json" "$work/test/capture.json"
chmod 755 "$work/test/native.test"
cp "$capture_py" "$work/scripts/capture.py"
cp "$dockerfile" "$work/docker/Dockerfile"

flock /tmp/mihomo-native-test-docker.lock \
    docker build -q -t mihomo-native-test:local "$work/docker" >/dev/null

install_apk='set -eu
arch=$(apk --print-arch)
apk mkpkg --info name:openwrt-test-deps --info version:1-r0 --info "arch:$arch" \
    --info "provides:uci=1 procd=1 kmod-tun=1 firewall4=1 ip-full=1 ca-bundle=1" \
    --output /tmp/deps.apk
printf "aarch64_cortex-a53\n%s\n" "$arch" > /etc/apk/arch
apk add --no-scripts --arch aarch64_cortex-a53 --allow-untrusted --repositories-file /dev/null /tmp/deps.apk /test/mihomo.apk'

docker run --rm \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    -v "$work/test:/test:ro" \
    mihomo-native-test:local \
    sh -c "$install_apk
ip addr add 192.0.2.1/24 dev lo
/test/native.test -test.v -test.timeout=90s"

docker run --rm \
    --privileged --network none \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    -v "$work/test:/test:ro" \
    -v "$work/scripts:/scripts:ro" \
    mihomo-native-test:local \
    sh -c "$install_apk
python3 /scripts/capture.py"
