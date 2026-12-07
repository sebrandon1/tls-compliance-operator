#!/usr/bin/env bash
# Fail unless the committed manager image is a released quay.io tag.
# Guards against dev refs (e.g. test-e2e) left behind by `make deploy` (#763).
set -euo pipefail

file="${1:-config/manager/kustomization.yaml}"
want_name="quay.io/bapalm/tls-compliance-operator"

name=$(awk '/- name: controller/{f=1} f&&/newName:/{print $2; exit}' "$file")
tag=$(awk '/- name: controller/{f=1} f&&/newTag:/{print $2; exit}' "$file")

if [[ "$name" != "$want_name" ]] || ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "ERROR: $file sets the controller image to '${name}:${tag}'." >&2
  echo "Expected ${want_name}:v<major>.<minor>.<patch>. Was it left over from 'make deploy IMG=...'?" >&2
  exit 1
fi
echo "OK: controller image is ${name}:${tag}"
