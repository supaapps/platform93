# Temporary availability risk acceptance pending https://github.com/ory/fosite/pull/892.
# Fixed UTC deadline, not relative to the build or the release tag.
def deadline: "2026-12-16T20:09:40Z";
def deferred($time):
  ($time < (deadline | fromdateiso8601)) and
  (.module == "github.com/go-jose/go-jose/v3") and (.version == "v3.0.5") and
  (.osv == "GO-2026-6810" or .osv == "GO-2026-6812" or .osv == "GO-2026-6813");

def check_scan($time):
  if (.[0].config | .protocol_version == "v1.0.0" and .scan_level == "symbol" and .scan_mode == "source")
     and any(.[]; .SBOM != null)
  then . else error("Missing or unexpected govulncheck scan") end
  | [ .[] | select(has("finding")) | .finding
      | if (.osv and .trace[0].module) then . else error("Invalid finding") end
      # As in the default govulncheck exit policy, only called symbols block.
      | select(.trace[0].function != null)
      | {osv, module: .trace[0].module, version: .trace[0].version}
    ] | unique
  | map(. + {deferred: deferred($time)});
