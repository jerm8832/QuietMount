#include "QMPolicy.h"
#include <stddef.h>

static bool ParseVersion(const char *s, unsigned parts[3]) {
    if (!s) return false;
    if (*s == 'v') ++s;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned value = 0, digits = 0;
        const char *start = s;
        while (*s >= '0' && *s <= '9') {
            if (++digits > 9) return false;
            value = value * 10 + (unsigned)(*s++ - '0');
        }
        if (!digits || (digits > 1 && *start == '0')) return false;
        parts[i] = value;
        if (!*s) return i >= 1;
        if (i == 2 || *s++ != '.') return false;
    }
    return false;
}

bool QMCompareVersions(const char *left, const char *right, int *comparison) {
    unsigned a[3] = {0}, b[3] = {0};
    if (!comparison || !ParseVersion(left, a) || !ParseVersion(right, b)) return false;
    *comparison = 0;
    for (unsigned i = 0; i < 3; ++i) {
        if (a[i] != b[i]) {
            *comparison = a[i] > b[i] ? 1 : -1;
            break;
        }
    }
    return true;
}

bool QMRecoveryAllowed(QMState state, bool automatic, bool held, bool paused,
                       double now, double lastRecovery) {
    return automatic && !held && !paused &&
           (state == QMIdle || state == QMOffline) &&
           (lastRecovery <= 0 || now - lastRecovery >= 60.0);
}
