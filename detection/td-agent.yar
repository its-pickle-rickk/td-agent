/*
 * td-agent / TD framework — Rust Linux RAT (td-enc-v1).
 * Campaigns: "0day-lib" (2026-11-15), "dadian2026" (2026-11-28, active at time of writing).
 * Static detection for the implant ELF. Defensive threat-intel; no offensive use.
 */
rule td_agent_rust_rat
{
    meta:
        description = "td-agent / TD framework Rust Linux RAT (td-enc-v1)"
        reference   = "https://github.com/its-pickle-rickk/td-agent"
        malware     = "td-agent"
        tlp         = "white"
    strings:
        $p1 = "td-enc-v1" ascii
        $p2 = "ENCSTART1" ascii
        $p3 = "ENCOK1" ascii
        $g  = "ChangeMe_GateToken" ascii        // kit default gate-token prefix
        $t1 = "TD_TUNPROTO" ascii
        $t2 = "TD_WSGATE" ascii
        $t3 = "TD_IDSALT" ascii
        $tpl = "@@TDHOST@@" ascii                // builder template placeholder
        $a1 = ".td-agent.lock" ascii
        $a2 = ".dsync_rs.cache" ascii
    condition:
        uint32(0) == 0x464c457f and             // ELF
        (
            ( $p1 and 2 of ($p2,$p3,$g,$tpl) ) or
            ( 4 of ($t1,$t2,$t3,$a1,$a2) )
        )
}

/*
 * The reused per-operator URL path-secret links delivery infrastructure to C2 and
 * survives infrastructure rotation across campaigns (seen in both 0day-lib and
 * dadian2026). High-confidence cross-campaign hunt term in binaries and network logs.
 */
rule td_agent_path_secret
{
    meta:
        description = "td-agent reused per-operator URL path-secret (delivery + C2 WS), survives infra rotation"
        reference   = "https://github.com/its-pickle-rickk/td-agent"
        malware     = "td-agent"
        tlp         = "white"
    strings:
        $s = "Q1fc8a9OCb7AsC6f" ascii
    condition:
        $s
}
