#!/bin/bash
#
# Runs Linux E2E tailnet and packet-capture tests against the packaged APK in Docker.

set -euo pipefail

WORK_DIR=""

abs_path() {
  local target=$1
  echo "$(CDPATH= cd -- "$(dirname "${target}")" && pwd)/$(basename "${target}")"
}

cleanup() {
  if [[ -z "${TEST_TMPDIR:-}" && -n "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}

main() {
  local mihomo_apk tailnet_bin config_json capture_json capture_py dockerfile
  mihomo_apk=$(abs_path "$1")
  tailnet_bin=$(abs_path "$2")
  config_json=$(abs_path "$3")
  capture_json=$(abs_path "$4")
  capture_py=$(abs_path "$5")
  dockerfile=$(abs_path "$6")

  WORK_DIR=${TEST_TMPDIR:-$(mktemp -d)}
  trap cleanup EXIT

  mkdir -p "${WORK_DIR}/test" "${WORK_DIR}/scripts" "${WORK_DIR}/docker"
  cp "${mihomo_apk}" "${WORK_DIR}/test/mihomo.apk"
  cp "${tailnet_bin}" "${WORK_DIR}/test/native.test"
  cp "${config_json}" "${WORK_DIR}/test/config.json"
  cp "${capture_json}" "${WORK_DIR}/test/capture.json"
  chmod 755 "${WORK_DIR}/test/native.test"
  cp "${capture_py}" "${WORK_DIR}/scripts/capture.py"
  cp "${dockerfile}" "${WORK_DIR}/docker/Dockerfile"

  flock /tmp/mihomo-native-test-docker.lock \
    docker build -q -t mihomo-native-test:local "${WORK_DIR}/docker" >/dev/null

  local install_apk='set -eu
arch=$(apk --print-arch)
apk mkpkg --info name:openwrt-test-deps --info version:1-r0 --info "arch:$arch" \
    --info "provides:uci=1 procd=1 kmod-tun=1 firewall4=1 ip-full=1 ca-bundle=1" \
    --output /tmp/deps.apk
printf "aarch64_cortex-a53\n%s\n" "$arch" > /etc/apk/arch
apk add --no-scripts --arch aarch64_cortex-a53 --allow-untrusted --repositories-file /dev/null /tmp/deps.apk /test/mihomo.apk'

  docker run --rm \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    -v "${WORK_DIR}/test:/test:ro" \
    mihomo-native-test:local \
    sh -c "${install_apk}
ip addr add 192.0.2.1/24 dev lo
/test/native.test -test.v -test.timeout=90s"

  docker run --rm \
    --privileged --network none \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.icmp_ratelimit=0 \
    -v "${WORK_DIR}/test:/test:ro" \
    -v "${WORK_DIR}/scripts:/scripts:ro" \
    mihomo-native-test:local \
    sh -c "${install_apk}
python3 /scripts/capture.py"
}

main "$@"
