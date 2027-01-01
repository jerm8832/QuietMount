#ifndef QM_POLICY_H
#define QM_POLICY_H

#include <stdbool.h>

typedef enum {
    QMIdle, QMWaiting, QMBusy, QMConnected, QMOffline, QMAuth, QMPaused, QMDisconnecting
} QMState;

// Compare stable major.minor[.patch] versions with an optional lowercase v.
// Returns false for malformed versions (including pre-release tags).
bool QMCompareVersions(const char *left, const char *right, int *comparison);

// A meaningful wake/network event may start a fresh capped cycle, but never
// override explicit pauses, manual shares, an active attempt or authentication.
bool QMRecoveryAllowed(QMState state, bool automatic, bool held, bool paused,
                       double now, double lastRecovery);
#endif
