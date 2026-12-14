/*
 * td-agent / TD framework — Rust RAT (td-enc-v1), Linux ELF and Windows PE.
 * Campaigns: "0day-lib" (2026-11-15), "dadian2026" (2026-11-26), "dk812" (2026-12-11),
 * campaign 3 (first seen in public scan data 2026-11-17), Windows build (2026-12-10).
 * Defensive threat-intel; no offensive use.
 *
 * Validated 2026-12-05: both rules compile cleanly. td_agent_rust_rat matches the x86-64
 * implants from both campaigns and does not match the stager or loader scripts.
 * Re-validated 2026-12-14: td_agent_rust_rat matches campaigns 1 and 3 (Linux ELF, all
 * 11 strings), campaign 2 (Linux ELF, 10 of 11; TD_WSGATE absent), and the Windows PE
 * build (10 of 11; .td-agent.lock absent — uses a mutex). td_agent_path_secret matches
 * all four builds.
 * False-positive test: 0 hits on a Linux distribution's /usr/bin (1,499 ELFs incl. 8 Go
 * binaries), /usr/lib (recursive), 5 builds of an unrelated Rust malware family
 * (mutant-v4), and 8,032 PE files (Mono assemblies + pip/setuptools stubs on the same host; none is a
 * native Rust program, so the PE side of this test is weak).
 *
 * Not to be confused with Treasure Data's Fluentd package, which is also called td-agent.
 */
rule td_agent_rust_rat
{
    meta:
        description = "td-agent / TD framework Rust RAT — Linux ELF or Windows PE (td-enc-v1)"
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
        ( uint32(0) == 0x464c457f or            // ELF
          uint16(0) == 0x5A4D ) and             // PE
        (
            ( $p1 and 2 of ($p2,$p3,$g,$tpl) ) or
            ( 4 of ($t1,$t2,$t3,$a1,$a2) )
        )
}

/*
 * HUNT RULE. The URL path-secret is a hardcoded kit constant (not a build-time placeholder)
 * compiled into every known build from this kit version. It appears in the implant binary,
 * the stager, the loader and the delivery URLs. It is present in all observed campaigns
 * (0day-lib, dadian2026, campaign 3). Whether it is a kit default that all users inherit, or
 * a value set once in the kit source by an operator, is not known. (The gate token, by
 * contrast, is a known kit default.) Overridable at runtime via TD_WSPATH / TD_WSGATE
 * env vars; the deployed value may differ from what is in the binary. This rule has no
 * file-type gate: it also matches the scripts, logs containing the string, and this
 * repository's own files.
 */
rule td_agent_path_secret
{
    meta:
        description = "td-agent URL path-secret (kit constant or unknown origin); hunt rule"
        reference   = "https://github.com/its-pickle-rickk/td-agent"
        malware     = "td-agent"
        tlp         = "CLEAR"
    strings:
        $s = "Q1fc8a9OCb7AsC6f" ascii
    condition:
        $s
}
