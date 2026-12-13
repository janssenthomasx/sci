#ifndef SCI_LLVM_PRIVATE_RELEASE_UNDO_H
#define SCI_LLVM_PRIVATE_RELEASE_UNDO_H

#include <stddef.h>

/* Compiler-local metadata. One entry per distinct register whose heap
 * ownership was cleared during emission of the current straight-line block. */
typedef struct { unsigned int slot; unsigned char is_malloc; unsigned int prov_root; } MallocClearUndo;
typedef struct { MallocClearUndo *entries; size_t count; size_t cap; } MallocUndoLog;

static inline MallocUndoLog release_undo_begin(MallocClearUndo *storage, size_t slots) {
    MallocUndoLog log = { storage, 0, storage ? slots : 0 };
    return log;
}

static inline int release_undo_ready(const MallocUndoLog *log, size_t registers) {
    return log->entries != NULL && log->cap >= registers && log->count <= log->cap;
}

#endif
