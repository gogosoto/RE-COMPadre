# The start code of the known PlayStation 1 program, and code written the way compilers of the console's time wrote it.
    .set noreorder
    .set noat
    .text
    .globl _start
_start:                         # sets gp once, as a real game's start code does
    lui   $gp, %hi(small_a+0x7ff0)
    addiu $gp, $gp, %lo(small_a+0x7ff0)
    jal   use_gp
    nop
    jal   muldiv
    addiu $a0, $zero, 6         # the instruction after a call runs before the call
    jal   sw
    addiu $a0, $zero, 2
    jal   gte
    nop
    jal   hop
    addiu $a0, $zero, 4
    jal   c_main
    nop
    jal   bios_puts
    nop

    .globl use_gp
use_gp:                         # small data through gp: reads one, writes the other
    lw    $v0, -0x7ff0($gp)
    nop
    addiu $v0, $v0, 1
    jr    $ra
    sw    $v0, -0x7fec($gp)

    .globl muldiv
muldiv:                         # a0 * 7, plus that divided by 7
    addiu $t0, $zero, 7
    mult  $a0, $t0
    mflo  $v0
    div   $zero, $v0, $t0
    bne   $t0, $zero, 1f        # the check a compiler of the time put after a division
    nop
    .word 0x00001770            # a trap word, as real games carry it here. It never runs
1:  mflo  $v1
    jr    $ra
    addu  $v0, $v0, $v1

    .globl sw
sw:                             # a switch through a jump table
    sltiu $at, $a0, 4
    beqz  $at, 9f
    sll   $t0, $a0, 2
    lui   $at, %hi(table)
    addu  $at, $at, $t0
    lw    $t0, %lo(table)($at)
    nop
    jr    $t0
    nop
c0: jr    $ra
    addiu $v0, $zero, 11
c1: jr    $ra
    addiu $v0, $zero, 22
c2: jr    $ra
    addiu $v0, $zero, 37
c3: jr    $ra
    addiu $v0, $zero, 41
9:  jr    $ra
    addiu $v0, $zero, -1

    .globl after_sw
after_sw:                       # stands right after the switch and only a table of pointers leads to it. It is not a case of the switch
    addu  $a0, $a0, $a0
    addu  $a0, $a0, $a0
    jr    $ra
    addiu $v0, $zero, 53

    .globl gte
gte:                            # the 3D maths unit. The assembler does not know most of its instructions, so they are written as numbers
    lui   $t0, %hi(vec)
    addiu $t0, $t0, %lo(vec)
    .word 0xC9000000            # lwc2 $0, 0($t0)
    .word 0xC9010004            # lwc2 $1, 4($t0)
    .word 0x48C00000            # ctc2 $zero, $0
    .word 0x4A180001            # a command: perspective transform
    .word 0x48027000            # mfc2 $v0, $14
    jr    $ra
    .word 0xE90E0008            # swc2 $14, 8($t0)

    .globl hop
hop:                            # ends by jumping to another function instead of calling it
    j     leaf_add
    addiu $a1, $zero, 5

    .globl bios_puts
bios_puts:                      # a call into the console's built-in system code: table B0, number 0x3F
    addiu $t2, $zero, 0xB0
    jr    $t2
    addiu $t1, $zero, 0x3F

    .section .rodata
table: .word c0, c1, c2, c3
    .data
vec:  .word 1, 2, 3
steps: .word after_sw, gte, hop
    .section .sdata, "aw"
small_a: .word 0x1234
small_b: .word 0
