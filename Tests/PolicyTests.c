#include "../QMPolicy.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    int cmp = 42;
    assert(QMCompareVersions("v0.4", "0.3", &cmp) && cmp == 1);
    assert(QMCompareVersions("v0.10", "0.4", &cmp) && cmp == 1);
    assert(QMCompareVersions("1.0", "v1.0.0", &cmp) && cmp == 0);
    assert(QMCompareVersions("v0.4.1", "0.4", &cmp) && cmp == 1);
    assert(QMCompareVersions("0.3", "0.4", &cmp) && cmp == -1);
    const char *bad[] = {"", "v", "1", "1.", "1.2.", "1.2.3.4", "v1.2-beta",
                         "1.2+build", "1.02", "1.-1", "1.2  ", "9999999999.2", NULL};
    for (int i = 0; bad[i]; ++i) assert(!QMCompareVersions(bad[i], "0.4", &cmp));
    assert(!QMCompareVersions(NULL, "0.4", &cmp));
    assert(!QMCompareVersions("0.4", "0.3", NULL));
    assert(QMRecoveryAllowed(QMOffline, true, false, false, 100, 0));
    assert(QMRecoveryAllowed(QMIdle, true, false, false, 160, 100));
    assert(!QMRecoveryAllowed(QMOffline, true, false, false, 159, 100));
    assert(!QMRecoveryAllowed(QMOffline, false, false, false, 100, 0));
    assert(!QMRecoveryAllowed(QMOffline, true, true, false, 100, 0));
    assert(!QMRecoveryAllowed(QMOffline, true, false, true, 100, 0));
    for (QMState s = QMIdle; s <= QMDisconnecting; ++s) {
        if (s != QMIdle && s != QMOffline)
            assert(!QMRecoveryAllowed(s, true, false, false, 100, 0));
    }
    puts("Version comparison and reconnect policy tests passed.");
    return 0;
}
