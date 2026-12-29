#ifndef INS_UTILITIES_VOICE_FIX_H
#define INS_UTILITIES_VOICE_FIX_H

// Fix for the CLC_VoiceData / SVC_VoiceData stack overflow in the Source 2006
// engine (CGameClient::ProcessVoiceData -> bf_read::ReadBits with an unbounded,
// wire-supplied bit count).
//
// The vulnerable call is repointed at a run-time-built thunk that clamps the
// bit count to the handler's stack buffer before tail-jumping into ReadBits.
// The thunk clamps TWO things, and both are required:
//
//   1. ReadBits(dst, nBits)                          -> the stack overflow
//   2. SV_BroadcastVoiceData(..., (nBits+7)/8, dst)  -> re-reads the same
//      field and copies that many bytes back out of the 4096-byte buffer
//
// Clamping only (1) still lets (2) over-read the stack buffer - on Windows that
// ends in a /GS fail-fast (0xC0000409).  The handler re-reads the message field
// for (2), so the thunk writes the clamped value back into it.  The field sits
// immediately in front of the bf_read the handler consumes:
//
//   Windows server handler : bf_read = msg+0x14, length = msg+0x10 (= this-4)
//   Windows client handler : bf_read = msg+0x18, length = msg+0x14 (= this-4)
//   Linux   server handler : bf_read = msg+0x14, length = msg+0x10 (= arg0-4)
//
// Optional server-side client capture (when onClampFn != 0):
//   On the cold path only (nBits > 0x8000), the server thunk passes the raw
//   CGameClient pointer and requested bit count to a C++ helper that snapshots
//   the offending client's userid/SteamID/IP into a static queue.  Actual
//   kick/ban commands are executed later in GameFrame() so no engine command
//   or disconnect runs re-entrantly during netchan packet parsing.
//
//   Windows server handler : ESI = CGameClient::IClientMessageHandler*,
//                            IClient* = ESI - 4 (verified by VfSiteServerGuard)
//   Linux   server handler : [esp+0x1024] = CGameClient* (caller [esp+0x1020]),
//                            IClient* = [esp+0x1024] + 4 (verified by guard)
//
// Calling convention
//   Windows: thiscall - `this` (the bf_read) in ECX, nBits = [esp+8].
//            ECX must survive the thunk: it IS ReadBits' `this` pointer.
//   Linux:   cdecl   - arg0/`this` on the stack at [esp+4], nBits = [esp+0Ch].
// Only eax/ecx/edx are touched (caller-saved in both ABIs), so nothing has to
// be preserved across the tail jump.
//
// Header-only and engine-free so the byte builder, call-site guard, and
// command formatter can be unit-tested on the host without the HL2SDK.

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#  define VF_BITS_OFFSET 8
#else
#  define VF_BITS_OFFSET 12
#endif

static const uint32_t VF_MAX_BITS = 0x8000u;   /* 4096 bytes = the voice buffer */
static const char     VF_BAN_REASON[] = "RCE Attempt";

enum VfAction {
    VF_ACTION_LOG_ONLY = 0,
    VF_ACTION_KICK     = 1,
    VF_ACTION_BAN      = 2
};

/* Snapshot of an offending client captured synchronously on the cold clamp
 * path and consumed asynchronously in GameFrame(). */
struct VfOffender {
    int      userid;
    int      slot;          /* 0-based player slot (-1 if unknown) */
    uint32_t bits;          /* raw wire bit count requested */
    uint32_t hits;          /* coalesced burst count */
    bool     isFake;
    bool     isLoopback;
    char     name[64];
    char     steamId[64];
    char     ip[64];        /* IPv4/IPv6 with :port stripped */
};

/* A byte range to inspect.  `p` points at the first byte, `va` is that byte's
 * runtime virtual address, `len` is the range length.  The guard works purely
 * from these three fields, which is what lets the host test run it over a file
 * image (va = 0, p = file contents, len = file size). */
struct VfCode {
    const unsigned char *p;
    uintptr_t va;
    size_t len;
};

/* One repointed `call bf_read::ReadBits`: where it is, the 5 bytes that were
 * there, the 5 bytes that replace them, and whether it passed the server
 * CGameClient guard (safe to extract IClient*). */
#define VF_MAX_SITES 4
struct VfSite {
    uintptr_t va;
    unsigned char orig[5];
    unsigned char patched[5];
    bool isServer;
};

static inline void VfPut32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

/** Build the thunk at `b` (which must be the address it will run from - the
 *  tail jump is a rel32) and return its length in bytes.
 *
 *  When `onClampFn == 0` (pure clamp thunk, used for client handler or when
 *  server client-capture guard did not match):
 *
 *   mov  edx,[esp+nBits]      ; the wire bit count
 *   cmp  edx,0x8000
 *   jbe  done
 *   mov  [lastBits],edx       ; remember what was asked for (for the log)
 *   mov  edx,0x8000
 *   inc  [clampCount]
 *   mov  [bf_read-4],edx      ; msg->m_nLength = clamped  (see above)
 * done:
 *   mov  [esp+nBits],edx
 *   jmp  bf_read::ReadBits
 *
 *  When `onClampFn != 0` (server clamp + client-capture thunk):
 *   On the cold path (> 0x8000) only, invokes `__cdecl onClampFn(rawClient, rawBits)`
 *   via `mov eax, imm32; call eax`, preserving ECX on Windows and 16-byte stack
 *   alignment on Linux, then clamps edx and writes [bf_read-4] = 0x8000.
 */
static inline size_t VfBuildThunk(unsigned char *b, uintptr_t readBits,
                                  uintptr_t clampCount, uintptr_t lastBits,
                                  uintptr_t onClampFn = 0)
{
    size_t n = 0;
    size_t jbe_at, done_at;

    b[n++] = 0x8B; b[n++] = 0x54; b[n++] = 0x24; b[n++] = (unsigned char)VF_BITS_OFFSET;
    b[n++] = 0x81; b[n++] = 0xFA; VfPut32(&b[n], VF_MAX_BITS); n += 4;
    jbe_at = n; b[n++] = 0x76; b[n++] = 0x00;
    b[n++] = 0x89; b[n++] = 0x15; VfPut32(&b[n], (uint32_t)lastBits); n += 4;

    if (onClampFn != 0) {
        b[n++] = 0xFF; b[n++] = 0x05; VfPut32(&b[n], (uint32_t)clampCount); n += 4;
#if defined(_WIN32)
        b[n++] = 0x51;                                                      /* push ecx (preserve bf_read*) */
        b[n++] = 0x52;                                                      /* push edx (rawBits) */
        b[n++] = 0x56;                                                      /* push esi (rawClient) */
        b[n++] = 0xB8; VfPut32(&b[n], (uint32_t)onClampFn); n += 4;         /* mov eax, onClampFn */
        b[n++] = 0xFF; b[n++] = 0xD0;                                       /* call eax */
        b[n++] = 0x83; b[n++] = 0xC4; b[n++] = 0x08;                        /* add esp, 8 */
        b[n++] = 0x59;                                                      /* pop ecx */
        b[n++] = 0xBA; VfPut32(&b[n], VF_MAX_BITS); n += 4;                 /* mov edx, 0x8000 */
        b[n++] = 0x89; b[n++] = 0x51; b[n++] = 0xFC;                        /* mov [ecx-4], edx */
#else
        /* Caller stack frame has `this` (CGameClient*) at [esp+0x1020]; after
         * `call thunk` pushed 4 bytes it sits at [esp+0x1024].  Reserve 4 bytes
         * before pushing 2 args (8 bytes) so ESP is 16-byte aligned at `call eax`. */
        b[n++] = 0x8B; b[n++] = 0x84; b[n++] = 0x24;
        VfPut32(&b[n], 0x1024u); n += 4;                                    /* mov eax, [esp+0x1024] */
        b[n++] = 0x83; b[n++] = 0xEC; b[n++] = 0x04;                        /* sub esp, 4 */
        b[n++] = 0x52;                                                      /* push edx (rawBits) */
        b[n++] = 0x50;                                                      /* push eax (rawClient) */
        b[n++] = 0xB8; VfPut32(&b[n], (uint32_t)onClampFn); n += 4;         /* mov eax, onClampFn */
        b[n++] = 0xFF; b[n++] = 0xD0;                                       /* call eax */
        b[n++] = 0x83; b[n++] = 0xC4; b[n++] = 0x0C;                        /* add esp, 12 */
        b[n++] = 0xBA; VfPut32(&b[n], VF_MAX_BITS); n += 4;                 /* mov edx, 0x8000 */
        b[n++] = 0x8B; b[n++] = 0x44; b[n++] = 0x24; b[n++] = 0x04;         /* mov eax, [esp+4] */
        b[n++] = 0x89; b[n++] = 0x50; b[n++] = 0xFC;                        /* mov [eax-4], edx */
#endif
    } else {
        b[n++] = 0xBA; VfPut32(&b[n], VF_MAX_BITS); n += 4;
        b[n++] = 0xFF; b[n++] = 0x05; VfPut32(&b[n], (uint32_t)clampCount); n += 4;
#if defined(_WIN32)
        b[n++] = 0x89; b[n++] = 0x51; b[n++] = 0xFC;                        /* mov [ecx-4], edx */
#else
        b[n++] = 0x8B; b[n++] = 0x44; b[n++] = 0x24; b[n++] = 0x04;         /* mov eax, [esp+4] */
        b[n++] = 0x89; b[n++] = 0x50; b[n++] = 0xFC;                        /* mov [eax-4], edx */
#endif
    }
    done_at = n;
    b[jbe_at + 1] = (unsigned char)(done_at - (jbe_at + 2));

    b[n++] = 0x89; b[n++] = 0x54; b[n++] = 0x24; b[n++] = (unsigned char)VF_BITS_OFFSET;
    b[n++] = 0xE9;
    VfPut32(&b[n], (uint32_t)(readBits - ((uintptr_t)&b[n + 4]))); n += 4;

    return n;
}

/** Verify a thunk that is already sitting at `self`.
 *
 *  Everything except the tail rel32 is compared byte for byte against what the
 *  builder emits for this (readBits, clampCount, lastBits, onClampFn) tuple;
 *  the rel32 cannot be compared because it is address dependent, so it is
 *  decoded and checked to land exactly on ReadBits from `self`.  Deliberately
 *  absolute instead of a hand-written list of offsets: a copy built for a
 *  different address, a stray byte or a partial write are all caught. */
static inline int VfCheckThunk(const unsigned char *b, size_t len, uintptr_t self,
                               uintptr_t readBits, uintptr_t clampCount,
                               uintptr_t lastBits, uintptr_t onClampFn = 0)
{
    unsigned char expect[96];
    size_t cmp_len;
    int32_t rel;
    size_t built;

    if (!b || len < 20 || len > sizeof(expect)) return 0;
    if (b[len - 5] != 0xE9) return 0;

    built = VfBuildThunk(expect, readBits, clampCount, lastBits, onClampFn);
    if (built != len) return 0;

    cmp_len = built - 4;
    if (memcmp(b, expect, cmp_len) != 0) return 0;

    memcpy(&rel, b + len - 4, sizeof(rel));
    if ((uintptr_t)((int64_t)self + (int64_t)len + rel) != readBits) return 0;
    return 1;
}

// ---------------------------------------------------------------------------
// Engine-free sanitization & ban command formatter (unit-testable on host)
// ---------------------------------------------------------------------------

static inline bool VfStrEqNoCase(const char *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

static inline void VfCopySafe(char *dst, size_t dstLen, const char *src)
{
    if (!dst || dstLen == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dstLen && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/* Strip trailing `:port` from an IPv4 address string (or `[ipv6]:port`). */
static inline void VfStripPort(const char *addr, char *out, size_t outLen)
{
    if (!out || outLen == 0) return;
    out[0] = '\0';
    if (!addr || !addr[0]) return;

    size_t n = 0;
    if (addr[0] == '[') {
        /* Bracketed IPv6: [addr]:port */
        const char *p = addr + 1;
        while (*p && *p != ']' && n + 1 < outLen) {
            out[n++] = *p++;
        }
        out[n] = '\0';
        return;
    }

    /* Count colons to distinguish IPv4:port (1 colon) from bare IPv6 (2+ colons). */
    int colons = 0;
    for (const char *p = addr; *p; p++) {
        if (*p == ':') colons++;
    }
    for (const char *p = addr; *p && n + 1 < outLen; p++) {
        if (colons == 1 && *p == ':') break;
        out[n++] = *p;
    }
    out[n] = '\0';
}

/* Strict whitelist check for SteamID strings before putting them into
 * ServerCommand(). Rejects pending/LAN/bot placeholders and metacharacters. */
static inline bool VfIsValidSteamId(const char *s)
{
    if (!s || !s[0]) return false;
    if (VfStrEqNoCase(s, "STEAM_ID_PENDING") ||
        VfStrEqNoCase(s, "STEAM_ID_LAN") ||
        VfStrEqNoCase(s, "BOT") ||
        VfStrEqNoCase(s, "UNKNOWN") ||
        VfStrEqNoCase(s, "HLTV")) {
        return false;
    }
    size_t len = 0;
    for (const char *p = s; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  c == '_' || c == ':' || c == '[' || c == ']';
        if (!ok) return false;
    }
    /* Must start with STEAM_ or [U: and have reasonable length. */
    if (len < 7 || len >= 48) return false;
    if (strncmp(s, "STEAM_", 6) != 0 && strncmp(s, "[U:", 3) != 0) return false;
    return true;
}

/* Strict whitelist check for remote IP strings before putting them into
 * ServerCommand(). Rejects loopback, unspecified, and metacharacters. */
static inline bool VfIsValidIp(const char *s)
{
    if (!s || !s[0]) return false;
    if (VfStrEqNoCase(s, "loopback") ||
        strcmp(s, "127.0.0.1") == 0 ||
        strcmp(s, "::1") == 0 ||
        strcmp(s, "0.0.0.0") == 0) {
        return false;
    }
    size_t len = 0;
    bool hasSep = false;
    for (const char *p = s; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F') ||
                  c == '.' || c == ':';
        if (!ok) return false;
        if (c == '.' || c == ':') hasSep = true;
    }
    return hasSep && len >= 3 && len < 48;
}

/* Format 0..3 ServerCommand strings for an offending client.
 * Never interpolates the attacker's player name into any console command.
 * `desc` receives a short human-readable summary of the action chosen. */
static inline int VfFormatPunishCommands(const VfOffender *off,
                                         int action,
                                         int banMinutes,
                                         bool stillConnected,
                                         bool hasSmBan,
                                         bool hasSmAddBan,
                                         bool hasSmBanIp,
                                         char *cmd1, size_t cmd1Len,
                                         char *cmd2, size_t cmd2Len,
                                         char *cmd3, size_t cmd3Len,
                                         char *desc, size_t descLen)
{
    if (cmd1 && cmd1Len) cmd1[0] = '\0';
    if (cmd2 && cmd2Len) cmd2[0] = '\0';
    if (cmd3 && cmd3Len) cmd3[0] = '\0';
    if (desc && descLen) desc[0] = '\0';

    if (!off) {
        VfCopySafe(desc, descLen, "clamped (no client)");
        return 0;
    }
    if (off->isFake) {
        VfCopySafe(desc, descLen, "clamped (fake client, not punished)");
        return 0;
    }
    if (action <= VF_ACTION_LOG_ONLY) {
        VfCopySafe(desc, descLen, "clamped only (voice_fix_action 0)");
        return 0;
    }

    int count = 0;
    char *slots[3] = { cmd1, cmd2, cmd3 };
    size_t lens[3] = { cmd1Len, cmd2Len, cmd3Len };

    if (action == VF_ACTION_KICK) {
        if (off->userid > 0) {
            snprintf(slots[count], lens[count], "kickid %d \"%s\"\n",
                     off->userid, VF_BAN_REASON);
            slots[count][lens[count] - 1] = '\0';
            count++;
            VfCopySafe(desc, descLen, "kickid");
        } else {
            VfCopySafe(desc, descLen, "kick skipped (no userid)");
        }
        return count;
    }

    /* VF_ACTION_BAN */
    if (banMinutes < 0) banMinutes = 0;
    bool validSteam = VfIsValidSteamId(off->steamId);
    bool validIp    = !off->isLoopback && VfIsValidIp(off->ip);
    bool hasAnySm   = hasSmBan || hasSmAddBan || hasSmBanIp;

    if (hasAnySm) {
        if (stillConnected && off->userid > 0 && validSteam && hasSmBan) {
            snprintf(slots[count], lens[count], "sm_ban #%d %d \"%s\"\n",
                     off->userid, banMinutes, VF_BAN_REASON);
            slots[count][lens[count] - 1] = '\0';
            count++;
            VfCopySafe(desc, descLen, "sm_ban");
            return count;
        }
        if (validSteam && hasSmAddBan) {
            snprintf(slots[count], lens[count], "sm_addban %d \"%s\" \"%s\"\n",
                     banMinutes, off->steamId, VF_BAN_REASON);
            slots[count][lens[count] - 1] = '\0';
            count++;
            if (off->userid > 0) {
                snprintf(slots[count], lens[count], "kickid %d \"%s\"\n",
                         off->userid, VF_BAN_REASON);
                slots[count][lens[count] - 1] = '\0';
                count++;
                VfCopySafe(desc, descLen, "sm_addban + kickid");
            } else {
                VfCopySafe(desc, descLen, "sm_addban");
            }
            return count;
        }
        if (!validSteam && validIp && hasSmBanIp) {
            snprintf(slots[count], lens[count], "sm_banip \"%s\" %d \"%s\"\n",
                     off->ip, banMinutes, VF_BAN_REASON);
            slots[count][lens[count] - 1] = '\0';
            count++;
            if (off->userid > 0) {
                snprintf(slots[count], lens[count], "kickid %d \"%s\"\n",
                         off->userid, VF_BAN_REASON);
                slots[count][lens[count] - 1] = '\0';
                count++;
                VfCopySafe(desc, descLen, "sm_banip + kickid");
            } else {
                VfCopySafe(desc, descLen, "sm_banip");
            }
            return count;
        }
    }

    /* Native SRCDS fallback (no SourceMod/SourceBans++, or missing specific sm_* cmd). */
    if (validSteam) {
        snprintf(slots[count], lens[count], "banid %d %s kick\n",
                 banMinutes, off->steamId);
        slots[count][lens[count] - 1] = '\0';
        count++;
        snprintf(slots[count], lens[count], "writeid\n");
        slots[count][lens[count] - 1] = '\0';
        count++;
        if (off->userid > 0) {
            snprintf(slots[count], lens[count], "kickid %d \"%s\"\n",
                     off->userid, VF_BAN_REASON);
            slots[count][lens[count] - 1] = '\0';
            count++;
        }
        VfCopySafe(desc, descLen, "native banid");
        return count;
    }

    if (validIp) {
        snprintf(slots[count], lens[count], "addip %d %s\n",
                 banMinutes, off->ip);
        slots[count][lens[count] - 1] = '\0';
        count++;
        snprintf(slots[count], lens[count], "writeip\n");
        slots[count][lens[count] - 1] = '\0';
        count++;
        if (off->userid > 0) {
            snprintf(slots[count], lens[count], "kickid %d \"%s\"\n",
                     off->userid, VF_BAN_REASON);
            slots[count][lens[count] - 1] = '\0';
            count++;
        }
        VfCopySafe(desc, descLen, "native addip");
        return count;
    }

    /* Neither valid SteamID nor valid remote IP (e.g. loopback + pending auth). */
    if (off->userid > 0) {
        snprintf(slots[count], lens[count], "kickid %d \"%s\"\n",
                 off->userid, VF_BAN_REASON);
        slots[count][lens[count] - 1] = '\0';
        count++;
        VfCopySafe(desc, descLen, "kickid (no valid SteamID/IP)");
        return count;
    }

    VfCopySafe(desc, descLen, "clamped (no valid SteamID/IP/userid)");
    return 0;
}

class IVEngineServer;
class ICvar;

// Implemented in voice_fix.cpp.  The plugin object in ins_utilities.cpp calls
// these; nothing here touches engine memory at include time.
bool VoiceFixInstall(void);
void VoiceFixRemove(void);
void VoiceFixUpdate(bool enabled, int action, int banMinutes,
                    IVEngineServer *pEngine, ICvar *pCvar);
void VoiceFixResetDedupe(void);
bool VoiceFixIsActive(void);

#endif /* INS_UTILITIES_VOICE_FIX_H */
