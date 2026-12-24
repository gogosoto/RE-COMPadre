/* A real main program holds its fixed data first, then its code, then the rest of its data. */
SECTIONS {
  . = 0x80010000;
  .rodata : { *(.rodata*) }
  . = ALIGN(4);
  .text : { *(.text*) }
  .data : { *(.data*) *(.sdata*) }
  .bss : { *(.sbss*) *(.bss*) *(COMMON) }
  /DISCARD/ : { *(.MIPS.abiflags) *(.reginfo) *(.pdr) *(.eh_frame*) *(.got*) }
}
