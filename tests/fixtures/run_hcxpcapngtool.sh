#!/bin/bash
# Prints what hcxpcapngtool finds in each pcap of a folder, one hashline a line:
#   <pcap name> <default|all> <MIC> <client> <ANonce> <message pair>
# Without message pairs 3 and 4 (MIC from the M3), which hashcat doesn't use.
#   bash tests/fixtures/run_hcxpcapngtool.sh tests/fixtures/handshakes > tests/fixtures/handshakes/hcxpcapngtool.txt
set -e
echo "# $(hcxpcapngtool --version)"
output=$(mktemp -d)
for pcap in "$1"/*.pcap; do
  name=$(basename "$pcap" .pcap)
  hcxpcapngtool -o "$output/$name.default" "$pcap" > /dev/null
  hcxpcapngtool --all --nonce-error-corrections=8 -o "$output/$name.all" "$pcap" > /dev/null
  for options in default all; do
    [ ! -e "$output/$name.$options" ] ||
      awk -F'*' -v prefix="$name $options" '$2 != "01" && $2 != "03" && $9 !~ /[34]$/ {print prefix, $3, $5, $7, $9}' \
        "$output/$name.$options" | sort -u
  done
done
rm -r "$output"
