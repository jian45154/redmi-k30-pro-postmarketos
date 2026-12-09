/* SPDX-License-Identifier: GPL-2.0-only */
.section .text.entry, "ax"
.global _start
_start:
	b start
	.word 0
	.quad 0x80000
	.quad image_end - _start
	.quad 0xa
	.quad 0, 0, 0
	.ascii "ARM\x64"
	.word 0
start:
	msr daifset, #0xf
	adrp x9, stack_end
	add x9, x9, :lo12:stack_end
	mov sp, x9
	bl prepare_tree
	cbz x0, refused

	/* Publish the rewritten DTB to the point of coherency. */
	mrs x9, ctr_el0
	ubfx x9, x9, #16, #4
	mov x10, #4
	lsl x9, x10, x9
	mov x10, x0
	adrp x11, tree_end
	add x11, x11, :lo12:tree_end
1:	dc cvac, x10
	add x10, x10, x9
	cmp x10, x11
	b.lo 1b
	dsb sy
	ic iallu
	dsb sy
	isb

	mov x1, xzr
	mov x2, xzr
	mov x3, xzr
	adrp x4, inner_image
	add x4, x4, :lo12:inner_image
	br x4
refused:
	wfe
	b refused

.section .data.tree, "aw"
.balign 4096
.global runtime_tree
runtime_tree:
	.space 0x40000
tree_end:
	.space 0x8000
stack_end:

.section .rodata.inputs, "a"
.balign 8
.global board_tree
board_tree:
	.incbin BOARD_DTB
.global boot_args
boot_args:
	.incbin BOOT_ARGS

.section .payload, "ax"
.global inner_image
inner_image:
	.incbin KERNEL_IMAGE
