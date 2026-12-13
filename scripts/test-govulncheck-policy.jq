include "govulncheck-policy";
def scan($id; $module; $version):
  [{config:{protocol_version:"v1.0.0",scan_level:"symbol",scan_mode:"source"}},
   {SBOM:{}}, {finding:{osv:$id,trace:[{module:$module,version:$version,function:"Parse"}]}}];

"github.com/go-jose/go-jose/v3" as $mod |
("2026-12-16T20:09:40Z" | fromdateiso8601) as $end |
scan("GO-2026-6810"; $mod; "v3.0.5") as $allowed |
scan("GO-2026-9999"; $mod; "v3.0.5") as $other |
($allowed | check_scan($end-1) | .[0].deferred) and
($allowed | check_scan($end) | .[0].deferred | not) and
($allowed + $other | check_scan($end-1) | all(.[]; .deferred) | not) and
(scan("GO-2026-6812"; $mod; "v3.0.6") | check_scan($end-1) | .[0].deferred | not) and
(scan("GO-2026-6813"; "other"; "v3.0.5") | check_scan($end-1) | .[0].deferred | not) and
(try ([] | check_scan($end) | false) catch true)
