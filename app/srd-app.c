/* srd-app -- the workload whose RUNTIME the demo inventories.
 *
 * Three properties matter and each is deliberate:
 *
 *  1. It is DYNAMICALLY linked (musl + zlib), so /proc/<pid>/maps carries
 *     file-backed executable mappings that name real shared objects. A static
 *     binary would map nothing but itself and the demo would have no runtime
 *     surface to enumerate at all.
 *
 *  2. It calls zlibVersion(), so `zlib` is a package the SBOM declares AND a
 *     shared object the process actually loads. That correspondence is what
 *     the clean baseline measures -- without it, "0 drift" could just mean
 *     "nothing was loaded".
 *
 *  3. It dlopen()s $SRD_SIDELOAD when set. That is the side-load drift case:
 *     code the process pulls in after the image was inventoried.
 *
 * It then sleeps forever, because the whole point is that the process is still
 * running when someone asks what is inside it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <dlfcn.h>
#include <zlib.h>

int main(void) {
    const char *side = getenv("SRD_SIDELOAD");

    printf("srd-app: linked against zlib %s\n", zlibVersion());

    if (side != NULL && *side != '\0') {
        void *h = dlopen(side, RTLD_NOW | RTLD_GLOBAL);
        if (h != NULL) {
            printf("srd-app: dlopen(%s) OK -- it is in my address space now\n", side);
        } else {
            printf("srd-app: dlopen(%s) FAILED: %s\n", side, dlerror());
        }
    }

    printf("srd-app: pid %d, running\n", (int)getpid());
    fflush(stdout);

    for (;;) {
        sleep(3600);
    }
    return 0;
}
