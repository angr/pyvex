// This code is GPLed by Yan Shoshitaishvili

#ifndef __VEXIR_H
#define __VEXIR_H

#include <stddef.h>
#include <libvex.h>

// Some info required for translation
extern int log_level;
extern VexTranslateArgs    vta;

extern char *msg_buffer;
extern size_t msg_current_size;
void clear_log(void);
// Accessors for the above. get_log returns NULL when the log is empty.
const char *get_log(size_t *size);
void set_log_level(int level);

//
// Initializes VEX. This function must be called before vex_lift
// can be used.
//
int vex_init(void);

typedef struct _ExitInfo {
	Int stmt_idx;
	Addr ins_addr;
	IRStmt *stmt;
} ExitInfo;

typedef enum {
	Dt_Unknown = 0x9000,
	Dt_Integer,
	Dt_FP,
	Dt_StoreInteger
} DataRefTypes;

typedef struct _DataRef {
	Addr data_addr;
	Int size;
	DataRefTypes data_type;
	Int stmt_idx;
	Addr ins_addr;
} DataRef;

typedef struct _ConstVal {
	Int tmp;
	Int stmt_idx;
	ULong value;  // 64-bit max
} ConstVal;

#define MAX_EXITS 400
#define MAX_DATA_REFS 2000
#define MAX_CONST_VALS 1000

typedef struct _VEXLiftResult {
	IRSB* irsb;
	Int size;
	Bool is_noop_block;
	// Whether the block reads or updates the x87 register stack
	Bool uses_x87_stack;
	// Conditional exits
	Int exit_count;
	ExitInfo exits[MAX_EXITS];
	// The default exit
	Int is_default_exit_constant;
	Addr default_exit;
	// Instruction addresses
	Int insts;
	Addr inst_addrs[200];
	// Data references
	Int data_ref_count;
	DataRef data_refs[MAX_DATA_REFS];
	// Constant propagation
	Int const_val_count;
	ConstVal const_vals[MAX_CONST_VALS];
} VEXLiftResult;

VEXLiftResult *vex_lift(
		VexArch guest,
		VexArchInfo archinfo,
		unsigned char *insn_start,
		unsigned long long insn_addr,
		unsigned int max_insns,
		unsigned int max_bytes,
		int opt_level,
		int traceflags,
		int allow_arch_optimizations,
		int strict_block_end,
		int collect_data_refs,
		int load_from_ro_regions,
		int const_prop,
		VexRegisterUpdates px_control,
		unsigned int lookback_amount);

Bool register_readonly_region(ULong start, ULong size, unsigned char* content);
void deregister_all_readonly_regions();
// Register the data reference window [start, end). With windows registered, a lift only records a data reference
// of an unknown size if its address is inside a window.
Bool register_data_ref_window(ULong start, ULong end);
void deregister_all_data_ref_windows();
Bool register_initial_register_value(UInt offset, UInt size, ULong value);
Bool reset_initial_register_values();

#endif
