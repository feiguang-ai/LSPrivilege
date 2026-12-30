.section .init.text,"ax",@progbits
.align 2
.word 0x6fbb3035
.globl init_module
.type init_module,%function
init_module:
    bti c
    b cleanup_impl
.size init_module, .-init_module

.section .exit.text,"ax",@progbits
.align 2
.word 0xe5c47d60
.globl cleanup_module
.type cleanup_module,%function
cleanup_module:
    bti c
    ret
.size cleanup_module, .-cleanup_module

.section .note.GNU-stack,"",@progbits
