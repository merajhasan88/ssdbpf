#!/bin/sh
# Runs the bpf_conformance tests against this crate's plugin.
#   ./conformance.sh            all tests (CPU version v4)
#   ./conformance.sh add        one test: tests/add.data
set -e
cd "$(dirname "$0")"
SUITE="${BPF_CONFORMANCE_DIR:?set BPF_CONFORMANCE_DIR to the folder where bpf_conformance is built}"
cargo build --release --bin conformance_plugin
if [ -n "$1" ]; then
    exec "$SUITE/build/bin/bpf_conformance_runner" --test_file_path "$SUITE/tests/$1.data" \
        --plugin_path target/release/conformance_plugin --cpu_version v4 --debug true
else
    exec "$SUITE/build/bin/bpf_conformance_runner" --test_file_directory "$SUITE/tests" \
        --plugin_path target/release/conformance_plugin --cpu_version v4
fi
