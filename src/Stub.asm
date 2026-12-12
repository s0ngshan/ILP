BITS 32
ORG 0

PH_MAGIC              equ 0
PH_VERSION            equ 4
PH_HEADER_SIZE        equ 8
PH_STUB_RVA           equ 12
PH_ORIGINAL_ENTRY     equ 16
PH_SECTION_COUNT      equ 20
PH_RECORDS_OFFSET     equ 24
PH_PAYLOAD_SIZE       equ 28

PACK_MAGIC            equ 0x31504C49
PACK_VERSION          equ 1
PACK_HEADER_SIZE      equ 64



_start:
    call .get_address

.get_address:
    pop ebx

    ; ebx = Stub起始地址
    sub ebx, .get_address - _start

    ; esi = 包头地址
    lea esi, [ebx + stub_end - _start]

    ; 检查包头基本格式
    cmp dword [esi + PH_MAGIC], PACK_MAGIC
    jne .invalid_header

    cmp dword [esi + PH_VERSION], PACK_VERSION
    jne .invalid_header

    cmp dword [esi + PH_HEADER_SIZE], PACK_HEADER_SIZE
    jne .invalid_header

    ; edx = 模块基址
    mov edx, ebx
    sub edx, [esi + PH_STUB_RVA]
    jc .invalid_header

    

.metadata_ready:
    ud2

.invalid_header:
    ud2

align 4, db 0
stub_end:

    