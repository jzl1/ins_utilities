// ============================================================================
// edict_guard.cpp - Hybrid LRU + high-watermark edict protection for INS:MIC
//
// Design summary:
//   - Polls active edicts every 0.5s (microseconds across <=2048 slots).
//   - Tracks per-slot (serial, firstSeen, killSentAt, kind) so newly dropped
//     ground weapons receive a configurable grace period for weapon_swap.
//   - Strict entity scope (never touches map props, generic items, or
//     CINSWeaponCache):
//       Priority 1: Orphaned non-ground weapons (not in any living player's
//                   m_hMyWeapons and either still bound to a stale/dead
//                   m_hOwner or EF_NODRAW) -- evicted immediately, no grace.
//       Priority 2: Player/bot ragdolls (CINSRagdoll / ins_ragdoll) -- oldest
//                   first (FIFO).
//       Priority 3: Ground weapons -- oldest first (FIFO), respecting
//                   weaponGrace unless active edicts reach hardWatermark.
//   - Pacing:
//       Normal / Elevated (>= softWatermark, < hardWatermark):
//         trickle up to 6 evictions per 0.5s pass to keep snapshot deltas and
//         Source 2006's EDICT_FREETIME cooldown smooth.
//       Critical (>= hardWatermark):
//         evict immediately with no per-pass cap and ignore weaponGrace until
//         projected active edicts drop below softWatermark.
//   - Safe deletion:
//       Routes through FireEntityInput(pEnt, "Kill", ...) -> UTIL_Remove so
//       CBaseEntity::UpdateOnRemove() and deferred CleanupDeleteList() run.
//       Falls back to engine->RemoveEdict(e) only if "Kill" returns false or
//       the same slot+serial survives >= 0.4s after "Kill".
//   - Logging:
//       Silent during routine cap trims; rate-limited (10s) pressure warnings
//       on soft/hard watermark crossing with a top-6 classname census on
//       critical pressure; on-demand `ins_util edicts` status command.
// ============================================================================
#include <stdio.h>
#include <string.h>

#include "tier0/dbg.h"
#include "eiface.h"
#include "edict.h"
#include "dlls/iplayerinfo.h"
#include "server_class.h"
#include "dt_send.h"
#include "iserverentity.h"
#include "datamap.h"
#include "variant_t.h"

#include "edict_guard.h"

// Forward-declare CBaseEntity matching ins_utilities.cpp layout (pointer-only).
class CBaseEntity;

// Externs supplied by ins_utilities.cpp.
extern IVEngineServer     *engine;
extern CGlobalVars        *gpGlobals;
extern IPlayerInfoManager *playerinfomanager;

extern int  FindSendPropOffset(SendTable *pTable, const char *pPropName);
extern bool FireEntityInput(CBaseEntity *pEnt, const char *szInput,
                            CBaseEntity *pActivator, CBaseEntity *pCaller,
                            variant_t val);
extern int  GetWeaponOwnerOffset();

namespace {

static const int   EG_MAX_EDICTS         = 2048;
static const float EG_POLL_INTERVAL      = 0.5f;
static const int   EG_TRICKLE_LIMIT      = 6;
static const float EG_KILL_FALLBACK_WAIT = 0.4f;
static const float EG_PRESSURE_LOG_CD    = 10.0f;
static const int   EG_EF_NODRAW          = 0x20;
static const int   EG_MAX_CENSUS_CLASSES = 128;
static const int   EG_TOP_CENSUS_COUNT   = 6;

enum TrackedKind
{
    KIND_NONE            = 0,
    KIND_RAGDOLL         = 1,
    KIND_GROUND_WEAPON   = 2,
    KIND_ORPHANED_WEAPON = 3
};

struct TrackedSlot
{
    int           serial;
    float         firstSeen;
    float         killSentAt;
    unsigned char kind;
};

struct Candidate
{
    int          index;
    edict_t     *edict;
    CBaseEntity *entity;
    float        firstSeen;
    bool         forceFallback;
};

struct ClassCensusEntry
{
    char name[48];
    int  count;
};

struct EdictGuardStats
{
    unsigned long evictedOrphaned;
    unsigned long evictedRagdolls;
    unsigned long evictedGroundWeapons;
    unsigned long killFallbacks;
};

static TrackedSlot     s_slots[EG_MAX_EDICTS];
static float           s_flLastPollTime        = 0.0f;
static float           s_flLastPressureLogTime = -1000.0f;
static bool            s_bWasCritical          = false;
static int             s_offset_m_fEffects     = -1;
static int             s_offset_m_hOwnerLocal  = -1;
static EdictGuardStats s_stats                 = { 0, 0, 0, 0 };

static void ClearSlot(int idx)
{
    if (idx < 0 || idx >= EG_MAX_EDICTS) return;
    s_slots[idx].serial     = -1;
    s_slots[idx].firstSeen  = 0.0f;
    s_slots[idx].killSentAt = 0.0f;
    s_slots[idx].kind       = KIND_NONE;
}

static void NormalizeConfig(const EdictGuardConfig &in, EdictGuardConfig &out)
{
    out.enabled     = in.enabled;
    out.maxRagdolls = in.maxRagdolls < 0 ? 0 : in.maxRagdolls;
    out.maxWeapons  = in.maxWeapons  < 0 ? 0 : in.maxWeapons;
    out.weaponGrace = in.weaponGrace < 0.0f ? 0.0f : in.weaponGrace;

    int soft = in.softWatermark;
    if (soft < 256)  soft = 256;
    if (soft > 2000) soft = 2000;

    int hard = in.hardWatermark;
    if (hard < soft + 32) hard = soft + 32;
    if (hard > 2020)      hard = 2020;

    out.softWatermark = soft;
    out.hardWatermark = hard;
}

static int ResolveWeaponOwnerOff(SendTable *pTable)
{
    int off = GetWeaponOwnerOffset();
    if (off > 0)
        return off;
    if (s_offset_m_hOwnerLocal <= 0 && pTable)
        s_offset_m_hOwnerLocal = FindSendPropOffset(pTable, "m_hOwner");
    return s_offset_m_hOwnerLocal;
}

static int ResolveEffectsOff(SendTable *pTable)
{
    if (s_offset_m_fEffects <= 0 && pTable)
        s_offset_m_fEffects = FindSendPropOffset(pTable, "m_fEffects");
    return s_offset_m_fEffects;
}

static bool IsPlayerRagdoll(const char *wcn, const char *cname)
{
    if (cname && strcmp(cname, "CINSRagdoll") == 0)
        return true;
    if (wcn && strcmp(wcn, "ins_ragdoll") == 0)
        return true;
    return false;
}

static bool IsManagedWeapon(const char *wcn, const char *cname)
{
    if (cname && strcmp(cname, "CINSWeaponCache") == 0)
        return false;
    if (wcn && strcmp(wcn, "weapon_cache") == 0)
        return false;

    if (wcn && strncmp(wcn, "weapon_", 7) == 0)
        return true;
    if (cname && (strncmp(cname, "CWeapon", 7) == 0
                  || strncmp(cname, "CINSWeapon", 10) == 0
                  || strstr(cname, "CombatWeapon") != NULL))
        return true;
    return false;
}

static void BuildLivingCarriedTable(bool carried[EG_MAX_EDICTS], int *outLivingPlayers)
{
    memset(carried, 0, sizeof(bool) * EG_MAX_EDICTS);
    if (outLivingPlayers) *outLivingPlayers = 0;
    if (!engine || !gpGlobals || !playerinfomanager)
        return;

#ifdef _LINUX
    // Audited in Linux server_i486.so SendTable DT_BaseCombatCharacter:
    // 0x0A30 is m_flNextAttack (float), 0x0A38 is m_hMyWeapons (7 handles).
    const int offset_mywep = 0x0A38;
#else
    // Audited in Windows server.dll SendTable DT_BaseCombatCharacter:
    // 0x0A24 is m_hMyWeapons (7 handles).
    const int offset_mywep = 0x0A24;
#endif

    int maxClients = gpGlobals->maxClients;
    if (maxClients > 64) maxClients = 64;

    for (int client = 1; client <= maxClients; client++)
    {
        edict_t *pe = engine->PEntityOfEntIndex(client);
        if (!pe || pe->IsFree()) continue;

        IPlayerInfo *info = playerinfomanager->GetPlayerInfo(pe);
        if (!info || !info->IsConnected() || info->IsDead()) continue;

        if (outLivingPlayers) (*outLivingPlayers)++;

        IServerUnknown *punk = pe->GetUnknown();
        if (!punk) continue;
        CBaseEntity *pPlayer = punk->GetBaseEntity();
        if (!pPlayer) continue;

        // INS:MIC player inventory holds up to 7 weapons (0x1C bytes).
        for (int w = 0; w < 7; w++)
        {
            unsigned long hWpn = *(unsigned long *)((char *)pPlayer + offset_mywep + w * 4);
            if (hWpn == 0xFFFFFFFFUL) continue;
            int wpnIdx = (int)(hWpn & 0xFFFUL);
            if (wpnIdx > maxClients && wpnIdx < EG_MAX_EDICTS)
                carried[wpnIdx] = true;
        }
    }
}

static void SortCandidatesOldestFirst(Candidate *arr, int count)
{
    for (int i = 1; i < count; i++)
    {
        Candidate key = arr[i];
        int j = i - 1;
        while (j >= 0 && (arr[j].firstSeen > key.firstSeen
                          || (arr[j].firstSeen == key.firstSeen && arr[j].index > key.index)))
        {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

static bool EvictCandidate(const Candidate &c, float now)
{
    if (!c.edict || c.edict->IsFree())
    {
        ClearSlot(c.index);
        return false;
    }

    if (c.forceFallback)
    {
        engine->RemoveEdict(c.edict);
        s_stats.killFallbacks++;
        ClearSlot(c.index);
        return true;
    }

    variant_t emptyVal;
    memset(&emptyVal, 0, sizeof(emptyVal));

    if (c.entity && FireEntityInput(c.entity, "Kill", NULL, NULL, emptyVal))
    {
        s_slots[c.index].killSentAt = now;
        return true;
    }

    // Fallback if AcceptInput("Kill") failed or returned false.
    engine->RemoveEdict(c.edict);
    s_stats.killFallbacks++;
    ClearSlot(c.index);
    return true;
}

static void FormatTopClassCensus(int highWater, char *outBuf, size_t outSize)
{
    if (!outBuf || outSize == 0) return;
    outBuf[0] = '\0';
    if (!engine) return;

    ClassCensusEntry entries[EG_MAX_CENSUS_CLASSES];
    int entryCount = 0;
    int overflowCount = 0;

    for (int i = 1; i < highWater; i++)
    {
        edict_t *e = engine->PEntityOfEntIndex(i);
        if (!e || e->IsFree()) continue;

        const char *name = e->GetClassName();
        if (!name || !name[0])
        {
            IServerUnknown *unk = e->GetUnknown();
            IServerNetworkable *net = unk ? unk->GetNetworkable() : NULL;
            ServerClass *sc = net ? net->GetServerClass() : NULL;
            name = (sc && sc->GetName()) ? sc->GetName() : "<unknown>";
        }

        int found = -1;
        for (int k = 0; k < entryCount; k++)
        {
            if (strcmp(entries[k].name, name) == 0)
            {
                found = k;
                break;
            }
        }

        if (found >= 0)
        {
            entries[found].count++;
        }
        else if (entryCount < EG_MAX_CENSUS_CLASSES)
        {
            strncpy(entries[entryCount].name, name, sizeof(entries[entryCount].name) - 1);
            entries[entryCount].name[sizeof(entries[entryCount].name) - 1] = '\0';
            entries[entryCount].count = 1;
            entryCount++;
        }
        else
        {
            overflowCount++;
        }
    }

    // Sort descending by count (insertion sort, no qsort dependency).
    for (int i = 1; i < entryCount; i++)
    {
        ClassCensusEntry key = entries[i];
        int j = i - 1;
        while (j >= 0 && entries[j].count < key.count)
        {
            entries[j + 1] = entries[j];
            j--;
        }
        entries[j + 1] = key;
    }

    int show = entryCount < EG_TOP_CENSUS_COUNT ? entryCount : EG_TOP_CENSUS_COUNT;
    size_t pos = 0;
    for (int i = 0; i < show && pos + 1 < outSize; i++)
    {
        int n = _snprintf(outBuf + pos, outSize - pos, "%s%s=%d",
                          (i > 0) ? ", " : "", entries[i].name, entries[i].count);
        if (n <= 0) break;
        if ((size_t)n >= outSize - pos) { pos = outSize - 1; break; }
        pos += (size_t)n;
    }
    if (overflowCount > 0 && pos + 1 < outSize)
    {
        _snprintf(outBuf + pos, outSize - pos, "%s<other>=%d",
                  (show > 0) ? ", " : "", overflowCount);
    }
    outBuf[outSize - 1] = '\0';
}

} // anonymous namespace

void EdictGuardReset()
{
    for (int i = 0; i < EG_MAX_EDICTS; i++)
        ClearSlot(i);
    s_flLastPollTime        = 0.0f;
    s_flLastPressureLogTime = -1000.0f;
    s_bWasCritical          = false;
    s_offset_m_fEffects     = -1;
    s_offset_m_hOwnerLocal  = -1;
    memset(&s_stats, 0, sizeof(s_stats));
}

void EdictGuardUpdate(const EdictGuardConfig &rawCfg)
{
    if (!rawCfg.enabled || !engine || !gpGlobals)
        return;

    float now = gpGlobals->curtime;
    if (now - s_flLastPollTime < EG_POLL_INTERVAL && s_flLastPollTime > 0.0f)
        return;
    s_flLastPollTime = now;

    EdictGuardConfig cfg;
    NormalizeConfig(rawCfg, cfg);

    int highWater = engine->GetEntityCount();
    if (highWater > EG_MAX_EDICTS) highWater = EG_MAX_EDICTS;
    if (highWater < 1) return;

    bool isCarried[EG_MAX_EDICTS];
    BuildLivingCarriedTable(isCarried, NULL);

    static Candidate orphanedList[EG_MAX_EDICTS];
    static Candidate ragdollList[EG_MAX_EDICTS];
    static Candidate groundList[EG_MAX_EDICTS];
    int orphanedCount = 0;
    int ragdollCount  = 0;
    int groundCount   = 0;
    int activeCount   = 0;

    edict_t *worldEdict = engine->PEntityOfEntIndex(0);
    if (worldEdict && !worldEdict->IsFree())
        activeCount++;

    // Clear stale tracking slots above current high-water mark.
    for (int i = highWater; i < EG_MAX_EDICTS; i++)
    {
        if (s_slots[i].serial != -1)
            ClearSlot(i);
    }

    int maxClients = gpGlobals->maxClients;
    for (int i = 1; i < highWater; i++)
    {
        edict_t *e = engine->PEntityOfEntIndex(i);
        if (!e || e->IsFree())
        {
            if (s_slots[i].serial != -1)
                ClearSlot(i);
            continue;
        }
        activeCount++;

        if (i <= maxClients)
        {
            if (s_slots[i].serial != -1)
                ClearSlot(i);
            continue;
        }

        IServerUnknown *unk = e->GetUnknown();
        if (!unk)
        {
            if (s_slots[i].serial != -1) ClearSlot(i);
            continue;
        }
        IServerNetworkable *net = unk->GetNetworkable();
        if (!net)
        {
            if (s_slots[i].serial != -1) ClearSlot(i);
            continue;
        }
        ServerClass *sc = net->GetServerClass();
        if (!sc)
        {
            if (s_slots[i].serial != -1) ClearSlot(i);
            continue;
        }

        const char *wcn   = e->GetClassName();
        const char *cname = sc->GetName();
        CBaseEntity *pEnt = unk->GetBaseEntity();

        unsigned char kind = KIND_NONE;
        if (IsPlayerRagdoll(wcn, cname))
        {
            kind = KIND_RAGDOLL;
        }
        else if (IsManagedWeapon(wcn, cname) && !isCarried[i])
        {
            bool hasStaleOwner = false;
            bool isNoDraw      = false;
            if (pEnt)
            {
                int ownerOff = ResolveWeaponOwnerOff(sc->m_pTable);
                if (ownerOff > 0)
                {
                    unsigned long hOwner = *(unsigned long *)((char *)pEnt + ownerOff);
                    if (hOwner != 0xFFFFFFFFUL)
                        hasStaleOwner = true;
                }
                int fxOff = ResolveEffectsOff(sc->m_pTable);
                if (fxOff > 0)
                {
                    int fx = *(int *)((char *)pEnt + fxOff);
                    if ((fx & EG_EF_NODRAW) != 0)
                        isNoDraw = true;
                }
            }
            kind = (hasStaleOwner || isNoDraw) ? KIND_ORPHANED_WEAPON : KIND_GROUND_WEAPON;
        }

        if (kind == KIND_NONE)
        {
            if (s_slots[i].serial != -1)
                ClearSlot(i);
            continue;
        }

        int serial = e->m_NetworkSerialNumber;
        TrackedSlot &slot = s_slots[i];
        if (slot.serial != serial || slot.kind != kind)
        {
            // Newly seen entity (or category changed, e.g. weapon dropped onto floor).
            slot.serial     = serial;
            slot.firstSeen  = now;
            slot.killSentAt = 0.0f;
            slot.kind       = kind;
        }

        bool forceFallback = false;
        if (slot.killSentAt > 0.0f)
        {
            if (now - slot.killSentAt < EG_KILL_FALLBACK_WAIT)
                continue; // Deferred Kill is still pending removal this tick.
            forceFallback = true;
        }

        Candidate cand;
        cand.index         = i;
        cand.edict         = e;
        cand.entity        = pEnt;
        cand.firstSeen     = slot.firstSeen;
        cand.forceFallback = forceFallback;

        if (kind == KIND_ORPHANED_WEAPON)
            orphanedList[orphanedCount++] = cand;
        else if (kind == KIND_RAGDOLL)
            ragdollList[ragdollCount++] = cand;
        else if (kind == KIND_GROUND_WEAPON)
            groundList[groundCount++] = cand;
    }

    bool critical = (activeCount >= cfg.hardWatermark);
    bool elevated = (activeCount >= cfg.softWatermark);
    int  budget   = critical ? EG_MAX_EDICTS : EG_TRICKLE_LIMIT;

    int projectedActive = activeCount;
    int evictedOrph     = 0;
    int evictedRag      = 0;
    int evictedGround   = 0;

    // Priority 1: Orphaned non-ground weapons (no grace age).
    if (orphanedCount > 0 && budget > 0)
    {
        SortCandidatesOldestFirst(orphanedList, orphanedCount);
        int limit = orphanedCount < budget ? orphanedCount : budget;
        for (int i = 0; i < limit; i++)
        {
            if (EvictCandidate(orphanedList[i], now))
            {
                evictedOrph++;
                s_stats.evictedOrphaned++;
                projectedActive--;
                budget--;
            }
        }
    }

    // Priority 2: Oldest ragdolls (FIFO).
    if (ragdollCount > 0 && budget > 0)
    {
        int excess = ragdollCount - cfg.maxRagdolls;
        if (excess < 0) excess = 0;

        int pressureNeed = 0;
        if (critical || elevated)
        {
            pressureNeed = projectedActive - (cfg.softWatermark - 1);
            if (pressureNeed < 0) pressureNeed = 0;
        }

        int target = excess > pressureNeed ? excess : pressureNeed;
        if (target > ragdollCount) target = ragdollCount;
        if (target > budget) target = budget;

        if (target > 0)
        {
            SortCandidatesOldestFirst(ragdollList, ragdollCount);
            for (int i = 0; i < target; i++)
            {
                if (EvictCandidate(ragdollList[i], now))
                {
                    evictedRag++;
                    s_stats.evictedRagdolls++;
                    projectedActive--;
                    budget--;
                }
            }
        }
    }

    // Priority 3: Oldest ground weapons (respecting weaponGrace unless critical).
    if (groundCount > 0 && budget > 0)
    {
        int excess = groundCount - cfg.maxWeapons;
        if (excess < 0) excess = 0;

        int pressureNeed = 0;
        if (critical || elevated)
        {
            pressureNeed = projectedActive - (cfg.softWatermark - 1);
            if (pressureNeed < 0) pressureNeed = 0;
        }

        int target = excess > pressureNeed ? excess : pressureNeed;
        if (target > groundCount) target = groundCount;
        if (target > budget) target = budget;

        if (target > 0)
        {
            SortCandidatesOldestFirst(groundList, groundCount);
            for (int i = 0; i < groundCount && evictedGround < target && budget > 0; i++)
            {
                if (!critical && (now - groundList[i].firstSeen) < cfg.weaponGrace)
                    continue;

                if (EvictCandidate(groundList[i], now))
                {
                    evictedGround++;
                    s_stats.evictedGroundWeapons++;
                    projectedActive--;
                    budget--;
                }
            }
        }
    }

    // Rate-limited pressure logging (silent during routine normal cap trims).
    if (elevated || critical)
    {
        bool escalatedToCritical = (critical && !s_bWasCritical);
        if (escalatedToCritical || (now - s_flLastPressureLogTime) >= EG_PRESSURE_LOG_CD)
        {
            s_flLastPressureLogTime = now;
            if (critical)
            {
                char census[320];
                FormatTopClassCensus(highWater, census, sizeof(census));
                Msg("[ins_utilities] edict_guard CRITICAL: active=%d->%d/%d (free=%d, highWater=%d) evicted[orph=%d rag=%d wpn=%d] top: %s\n",
                    activeCount, projectedActive, EG_MAX_EDICTS,
                    EG_MAX_EDICTS - projectedActive, highWater,
                    evictedOrph, evictedRag, evictedGround, census);
            }
            else
            {
                Msg("[ins_utilities] edict_guard ELEVATED: active=%d->%d/%d (free=%d, highWater=%d) evicted[orph=%d rag=%d wpn=%d]\n",
                    activeCount, projectedActive, EG_MAX_EDICTS,
                    EG_MAX_EDICTS - projectedActive, highWater,
                    evictedOrph, evictedRag, evictedGround);
            }
        }
    }
    s_bWasCritical = critical;
}

void EdictGuardPrintStatus(const EdictGuardConfig &rawCfg)
{
    if (!engine || !gpGlobals)
    {
        Msg("[ins_utilities] edict_guard: engine not active\n");
        return;
    }

    EdictGuardConfig cfg;
    NormalizeConfig(rawCfg, cfg);

    int highWater = engine->GetEntityCount();
    if (highWater > EG_MAX_EDICTS) highWater = EG_MAX_EDICTS;

    bool isCarried[EG_MAX_EDICTS];
    int livingPlayers = 0;
    BuildLivingCarriedTable(isCarried, &livingPlayers);

    int activeCount   = 0;
    edict_t *worldEdict = engine->PEntityOfEntIndex(0);
    if (worldEdict && !worldEdict->IsFree())
        activeCount++;
    int ragdollCount  = 0;
    int groundCount   = 0;
    int orphanedCount = 0;
    int carriedCount  = 0;
    int maxClients    = gpGlobals->maxClients;

    for (int i = 1; i < highWater; i++)
    {
        edict_t *e = engine->PEntityOfEntIndex(i);
        if (!e || e->IsFree()) continue;
        activeCount++;

        if (i <= maxClients) continue;

        IServerUnknown *unk = e->GetUnknown();
        if (!unk) continue;
        IServerNetworkable *net = unk->GetNetworkable();
        if (!net) continue;
        ServerClass *sc = net->GetServerClass();
        if (!sc) continue;

        const char *wcn   = e->GetClassName();
        const char *cname = sc->GetName();
        CBaseEntity *pEnt = unk->GetBaseEntity();

        if (IsPlayerRagdoll(wcn, cname))
        {
            ragdollCount++;
        }
        else if (IsManagedWeapon(wcn, cname))
        {
            if (isCarried[i])
            {
                carriedCount++;
            }
            else
            {
                bool hasStaleOwner = false;
                bool isNoDraw      = false;
                if (pEnt)
                {
                    int ownerOff = ResolveWeaponOwnerOff(sc->m_pTable);
                    if (ownerOff > 0)
                    {
                        unsigned long hOwner = *(unsigned long *)((char *)pEnt + ownerOff);
                        if (hOwner != 0xFFFFFFFFUL)
                            hasStaleOwner = true;
                    }
                    int fxOff = ResolveEffectsOff(sc->m_pTable);
                    if (fxOff > 0)
                    {
                        int fx = *(int *)((char *)pEnt + fxOff);
                        if ((fx & EG_EF_NODRAW) != 0)
                            isNoDraw = true;
                    }
                }
                if (hasStaleOwner || isNoDraw)
                    orphanedCount++;
                else
                    groundCount++;
            }
        }
    }

    const char *state = "NORMAL";
    if (activeCount >= cfg.hardWatermark)
        state = "CRITICAL";
    else if (activeCount >= cfg.softWatermark)
        state = "ELEVATED";

    char census[320];
    FormatTopClassCensus(highWater, census, sizeof(census));

    Msg("[ins_utilities] edict_guard (%s, %s): active=%d/%d free=%d highWater=%d/%d\n",
        cfg.enabled ? "ON" : "OFF", state,
        activeCount, EG_MAX_EDICTS, EG_MAX_EDICTS - activeCount,
        highWater, EG_MAX_EDICTS);
    Msg("[ins_utilities]   config: max_ragdolls=%d max_weapons=%d weapon_grace=%.1fs soft=%d hard=%d\n",
        cfg.maxRagdolls, cfg.maxWeapons, cfg.weaponGrace, cfg.softWatermark, cfg.hardWatermark);
    Msg("[ins_utilities]   live: players_alive=%d carried_wpns=%d ground_wpns=%d orphaned_wpns=%d ragdolls=%d\n",
        livingPlayers, carriedCount, groundCount, orphanedCount, ragdollCount);
    Msg("[ins_utilities]   evicted (map): orphaned=%lu ragdolls=%lu ground_wpns=%lu kill_fallbacks=%lu\n",
        s_stats.evictedOrphaned, s_stats.evictedRagdolls,
        s_stats.evictedGroundWeapons, s_stats.killFallbacks);
    Msg("[ins_utilities]   top classes: %s\n", census[0] ? census : "<none>");
}
