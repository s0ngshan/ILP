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

SECTION_RECORD_SIZE   equ 20
MAX_PACK_RECORDS      equ 95

SR_SOURCE_OFFSET      equ 0
SR_COMPRESSED_SIZE    equ 4
SR_DESTINATION_RVA    equ 8
SR_ORIGINAL_SIZE      equ 12
SR_CHARACTERISTICS    equ 16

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
    ; payload至少包含Stub和一个完整包头
    mov eax, [esi + PH_PAYLOAD_SIZE]
    cmp eax, stub_end - _start + PACK_HEADER_SIZE
    jb .invalid_header

    ; 检查Stub地址 + payload长度是否发生地址回绕
    add eax, ebx
    jc .invalid_header

    ; ecx = 记录数量
    mov ecx, [esi + PH_SECTION_COUNT]
    cmp ecx, MAX_PACK_RECORDS
    ja .invalid_header

    ; edi暂时保存记录数组对Stub的偏移
    mov edi, [esi + PH_RECORDS_OFFSET]

    ; 记录数组不能落入Stub或包头内部
    cmp edi, stub_end - _start + PACK_HEADER_SIZE
    jb .invalid_header

    ; 记录数组起点不能超过payload末尾
    mov eax, [esi + PH_PAYLOAD_SIZE]
    cmp edi, eax
    ja .invalid_header

    ; eax = 从记录数组起点到payload末尾的长度
    sub eax, edi

    imul ebp, ecx, SECTION_RECORD_SIZE
    cmp ebp, eax
    ja .invalid_header

    ; edi =记录数组的实际地址
    add edi, ebx
    jc .invalid_header 

.records_ready:
    ; 计算压缩数据区允许的最小偏移
    add ebp, [esi + PH_RECORDS_OFFSET]
    jc .invalid_header

.record_loop:
    ; ecx = 剩余记录数量
    test ecx, ecx
    jz .records_ready

    ; 压缩流不能落入Stub、包头或记录数组内部
    mov eax, [edi + SR_SOURCE_OFFSET]
    cmp eax, ebp
    jb .invalid_header

    ; 压缩流起点不能超过payload末尾
    cmp eax, [esi + PH_PAYLOAD_SIZE]
    ja .invalid_header

    ; eax = 从压缩流起点到payload末尾的长度
    mov eax, [esi + PH_PAYLOAD_SIZE]
    sub eax, [edi + SR_SOURCE_OFFSET]

    ; 当前格式中的有效记录必须包含压缩数据流
    cmp dword [edi + SR_COMPRESSED_SIZE], eax
    ja .invalid_header

    ; 压缩长度不能超过剩余空间
    cmp dword [edi + SR_COMPRESSED_SIZE], eax
    ja .invalid_header

    ; houxu 

    add edi, SECTION_RECORD_SIZE
    dec ecx
    jmp .record_loop

.invalid_header:
    ud2

align 4, db 0
stub_end:

    