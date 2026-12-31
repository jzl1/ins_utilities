// ============================================================================
// edict_guard.h - Hybrid LRU + high-watermark edict protection for INS:MIC
//
// Replaces the legacy fixed-interval battlefield sweep with a pressure-aware,
// oldest-first eviction guard designed for Source 2006's MAX_EDICTS (2048)
// limit under heavy bot/instant-respawn workloads.
// ============================================================================
#ifndef INSUTIL_EDICT_GUARD_H
#define INSUTIL_EDICT_GUARD_H

struct EdictGuardConfig
{
    bool  enabled;
    int   maxRagdolls;
    int   maxWeapons;
    float weaponGrace;
    int   softWatermark;
    int   hardWatermark;
};

// Reset all tracked edict state and cumulative counters (call on LevelInit).
void EdictGuardReset();

// Periodic frame update (call from GameFrame while simulating).
// Polls internally every 0.5s; returns immediately between polls.
void EdictGuardUpdate(const EdictGuardConfig &cfg);

// Print a live edict summary, tracked category counts, cumulative eviction
// stats, and top-6 classname census to the server console (`ins_util edicts`).
void EdictGuardPrintStatus(const EdictGuardConfig &cfg);

#endif // INSUTIL_EDICT_GUARD_H
