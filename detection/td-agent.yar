/*
 * td-agent / TD framework — Rust Linux RAT (td-enc-v1).
 * Campaigns: "0day-lib" (2026-11-15), "dadian2026" (2026-11-28).
 * Static detection for the Linux implant ELF. Other platforms reported by third parties are
 * not covered. Defensive threat-intel; no offensive use.
 *
 * Validated 2026-12-05: both rules compile cleanly. td_agent_rust_rat matches the x86-64
 * implants from both campaigns and does not match the stager or loader scripts.
 *
 * Not to be confused with Treasure Data's Fluentd package, which is also called td-agent.
 */
rule td_agent_rust_rat
{
    meta:
        description = "td-agent / TD framework Rust Linux RAT (td-enc-v1)"
        reference   = "https://github.com/its-pickle-rickk/td-agent"
        malware     = "td-agent"
        tlp         = "CLEAR"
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
 * HUNT RULE. The URL path-secret is compiled into both implant builds and appears in the
 * stager, the loader and the delivery URLs. It links delivery infrastructure to C2 and
 * survived an infrastructure rotation (seen in both 0day-lib and dadian2026). Whether it is
 * set per operator or is a kit default is not known. This rule has no file-type gate: it also
 * matches the scripts, logs containing the string, and this repository's own files.
 */
rule td_agent_path_secret
{
    meta:
        description = "td-agent reused URL path-secret (delivery + C2 WS), survives infra rotation; hunt rule"
        reference   = "https://github.com/its-pickle-rickk/td-agent"
        malware     = "td-agent"
        tlp         = "CLEAR"
    strings:
        $s = "Q1fc8a9OCb7AsC6f" ascii
    condition:
        $s
}
