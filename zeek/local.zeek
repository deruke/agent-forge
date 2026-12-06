# agent-forge Zeek site policy: protocol-aware, JSON, host-parseable egress logs.
# In cluster mode the logger merges all workers into ONE log set (one conn.log).
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/files/hash          # md5/sha1/sha256 in files.log
@load policy/tuning/json-logs.zeek

# JSON output for easy host-side parsing (jq, SIEM ingest).
redef LogAscii::use_json = T;

# Virtual NICs (veth/tun) offload checksums, so packets look "bad" to Zeek and
# get dropped. Ignore checksums cluster-wide (script equivalent of `zeek -C`).
redef ignore_checksums = T;
