/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
PHDRS
{
	code PT_LOAD FLAGS(5);
	data PT_LOAD FLAGS(6);
	kernel PT_LOAD FLAGS(5);
}
SECTIONS
{
	. = 0x80000;
	.text : { KEEP(*(.text.entry)) *(.text .text.*) } :code
	.rodata : { *(.rodata .rodata.*) } :code
	.data : { *(.data .data.*) } :data
	.bss : { *(.bss .bss.*) *(COMMON) } :data
	ASSERT(. <= 0x200000, "shim or runtime DTB exceeds prefix")

	/* ABL places the outer image at base + 0x80000. The inner
	   Image has text_offset = 0 and must start at a 2 MiB boundary. */
	.payload 0x200000 : {
		KEEP(*(.payload))
		. = kernel_runtime;
	} :kernel
	image_end = .;
	/DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
