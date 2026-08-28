/* srd-plugin.so -- the object that executes and that nobody declared.
 *
 * It is built in the BUILDER stage and deliberately never copied into the
 * shipped image. syft therefore cannot see it: it is not on the filesystem the
 * SBOM inventories. It reaches the running container two ways in this demo --
 * downloaded and dlopen()ed, or downloaded and LD_PRELOADed -- and in both it
 * ends up as an executable file-backed mapping in /proc/<pid>/maps.
 *
 * The constructor runs BEFORE main() under LD_PRELOAD. That is the whole
 * argument: by the time any build-time gate could have an opinion, this code
 * has already executed.
 */
#include <stdio.h>
#include <unistd.h>

__attribute__((constructor))
static void srd_plugin_init(void) {
    fprintf(stderr,
            "srd-plugin: constructor executed in pid %d -- "
            "no SBOM component describes me\n",
            (int)getpid());
    fflush(stderr);
}
