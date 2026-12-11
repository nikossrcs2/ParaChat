#ifndef PM_FFI_H
#define PM_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

/// Create a mobile core (holds at most one unlocked profile).
/// Returns an opaque handle for pm_call/pm_free.
void *pm_new(void);

/// Free a core created by pm_new.
void pm_free(void *core);

/// Invoke `method` with a JSON request object on `core`.
/// Returns a malloc'd JSON envelope string owned by the caller:
/// {"ok": true, "data": ...} or {"ok": false, "error": "..."}.
/// Release it with pm_free_string.
char *pm_call(void *core, const char *method, const char *json);

/// Free a string returned by pm_call.
void pm_free_string(char *s);

#ifdef __cplusplus
}
#endif

#endif
