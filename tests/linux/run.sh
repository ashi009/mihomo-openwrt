#!/bin/sh
set -eu
repo=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
work=${1:?usage: tests/linux/run.sh WORK_DIRECTORY}
mkdir -p "$work"
work=$(CDPATH= cd -- "$work" && pwd)

jsonnet -J "$repo/config" "$repo/tests/linux/config.jsonnet" > "$work/config.json"
jsonnet -J "$repo/config" "$repo/tests/linux/capture.jsonnet" > "$work/capture.json"

cd "$repo"
bazel test //tests:no_gvisor_test //tests/automation:all
bazel test @com_github_metacubex_mihomo//dns:dns_test --test_filter='^(TestAddressAnswerTTLs|TestDNSNames|TestCapturePublisherCaptureWins)$'
bazel test @com_github_metacubex_mihomo//tunnel:tunnel_test --test_filter='^TestMatchDomainDirect$'
bazel test @com_tailscale//net/dnscache:dnscache_test --test_filter='^TestResolverLookupHook$'

bazel build //:mihomo_linux_arm64
mihomo_bin=$(bazel cquery --output=files //:mihomo_linux_arm64)
cp -f "$mihomo_bin" "$work/mihomo"
chmod 755 "$work/mihomo"
strings "$work/mihomo" | grep -Eo '^(tailscale\.com|github\.com/[^/]+/[^/]+|gvisor\.dev)(/[A-Za-z0-9_-]+)*' | sort -u > "$work/runtime-deps.txt"

bazel build --config=tailnet_test //native/component/tailnet:tailnet_test
tailnet_bin=$(bazel cquery --config=tailnet_test --output=files //native/component/tailnet:tailnet_test)
cp -f "$tailnet_bin" "$work/native.test"
chmod 755 "$work/native.test"

docker build -t mihomo-native-test:local "$repo/tests/linux"
docker run --rm --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 -v "$work:/test:ro" mihomo-native-test:local sh -c 'ip addr add 192.0.2.1/24 dev lo; /test/native.test -test.v -test.timeout=90s'
docker run --rm --privileged --network none --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 -v "$work:/test:ro" -v "$repo/tests/linux:/scripts:ro" -v "$repo/openwrt:/package:ro" mihomo-native-test:local python3 /scripts/capture.py
