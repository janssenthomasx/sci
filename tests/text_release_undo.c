/* Pure compiler metadata: no heap operations or generated target execution.
 * cc -std=c11 -Wall -Wextra -Werror tests/text_release_undo.c -o check-ledger */
#include <assert.h>
#include "../src/emit_llvm_llvmc/release_undo.h"

int main(void) {
    MallocClearUndo entries[3] = {0};
    MallocUndoLog empty = release_undo_begin(NULL, 3);
    assert(empty.cap == 0 && empty.count == 0);
    assert(!release_undo_ready(&empty, 3));

    MallocUndoLog active = release_undo_begin(entries, 3);
    assert(active.entries == entries && active.count == 0 && active.cap == 3);
    assert(release_undo_ready(&active, 3));
    assert(!release_undo_ready(&active, 4));
    active.count = 3; /* All distinct slots are already represented. */
    assert(release_undo_ready(&active, 3));

    MallocUndoLog next = release_undo_begin(entries, 2);
    assert(next.count == 0 && next.cap == 2 && release_undo_ready(&next, 2));
    return 0;
}
