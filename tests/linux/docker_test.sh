#!/bin/sh
set -eu

mihomo_bin=$(CDPATH= cd -- "$(dirname "$1")" && pwd)/$(basename "$1")
tailnet_bin=$(CDPATH= cd -- "$(dirname "$2")" && pwd)/$(basename "$2")
config_json=$(CDPATH= cd -- "$(dirname "$3")" && pwd)/$(basename "$3")
capture_json=$(CDPATH= cd -- "$(dirname "$4")" && pwd)/$(basename "$4")
capture_py=$(CDPATH= cd -- "$(dirname "$5")" && pwd)/$(basename "$5")
dockerfile=$(CDPATH= cd -- "$(dirname "$6")" && pwd)/$(basename "$6")
fw_bin=$(CDPATH= cd -- "$(dirname "$7")" && pwd)/$(basename "$7")
fw_uci=$(CDPATH= cd -- "$(dirname "$8")" && pwd)/$(basename "$8")

work=${TEST_TMPDIR:-$(mktemp -d)}
mkdir -p "$work/test" "$work/scripts" "$work/package" "$work/docker"
cp "$mihomo_bin" "$work/test/mihomo"
cp "$tailnet_bin" "$work/test/native.test"
cp "$config_json" "$work/test/config.json"
cp "$capture_json" "$work/test/capture.json"
chmod 755 "$work/test/mihomo" "$work/test/native.test"
cp "$capture_py" "$work/scripts/capture.py"
cp "$fw_bin" "$work/package/mihomo-firewall"
cp "$fw_uci" "$work/package/tailnet-firewall.uci"
cp "$dockerfile" "$work/docker/Dockerfile"

flock /tmp/mihomo-native-test-docker.lock \
    docker build -q -t mihomo-native-test:local "$work/docker" >/dev/null

docker run --rm \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    -v "$work/test:/test:ro" \
    mihomo-native-test:local \
    sh -c 'ip addr add 192.0.2.1/24 dev lo; /test/native.test -test.v -test.timeout=90s'

docker run --rm \
    --privileged --network none \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    -v "$work/test:/test:ro" \
    -v "$work/scripts:/scripts:ro" \
    -v "$work/package:/package:ro" \
    mihomo-native-test:local \
    python3 /scripts/capture.py
