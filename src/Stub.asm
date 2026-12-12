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
PH_ORIGINAL_IMAGE_SIZE      equ 40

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
    ; 基本检查
    mov eax, [esi + PH_ORIGINAL_IMAGE_SIZE]
    test eax,eax
    jz .invalid_header

    cmp eax, [esi + PH_STUB_RVA]
    ja .invalid_header

    add eax, edx
    jc .invalid_header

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
    jz .records_checked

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
    cmp dword [edi + SR_COMPRESSED_SIZE], 0
    je .invalid_header

    ; 压缩长度不能超过剩余空间
    cmp dword [edi + SR_COMPRESSED_SIZE], eax
    ja .invalid_header

    ; 有效记录必须恢复至少一个字节
    cmp dword [edi + SR_ORIGINAL_SIZE], 0
    je .invalid_header

    ; 目标RVA不能超过范围
    mov eax, [edi + SR_DESTINATION_RVA]
    cmp eax, [esi + PH_ORIGINAL_IMAGE_SIZE]
    ja .invalid_header

    ; eax = 从目标RVA到原始模块末尾的长度
    mov eax, [esi + PH_ORIGINAL_IMAGE_SIZE]
    sub eax, [edi + SR_DESTINATION_RVA]

    ; 原始长度不能超过剩余空间
    cmp dword [edi + SR_ORIGINAL_SIZE], eax
    ja .invalid_header

    add edi, SECTION_RECORD_SIZE
    dec ecx
    jmp .record_loop

.records_checked:
    ud2

.invalid_header:
    ud2

rle_decode:
    push ebp
    mov ebp, esp
    sub esp, 12

    ; 局部变量：
    ; [ebp-4]  high：已左移四位的高半字节
    ; [ebp-8]  has_high：是否正在等待低半字节
    ; [ebp-12] value：当前游程的半字节值

    push ebx
    push esi
    push edi

    mov esi, [ebp + 8]       ; 输入地址
    mov ecx, [ebp + 12]      ; 剩余输入字节数
    mov edi, [ebp + 16]      ; 输出地址
    mov edx, [ebp + 20]      ; 剩余输出字节数

    xor eax, eax
    mov [ebp - 4], eax
    mov [ebp - 8], eax
    mov [ebp - 12], eax

    ; 空输入也通过统一的完成条件判断
    test ecx, ecx
    jz .finish

    ; 非空输入必须有有效的输入地址
    test esi, esi
    jz .fail

    ; 检查输入地址范围是否回绕
    mov eax, esi
    add eax, ecx
    jc .fail

    ; 非空压缩流不可能有效恢复成零字节
    test edx, edx
    jz .fail

    test edi, edi
    jz .fail

    ; 检查输出地址范围是否回绕
    mov eax, edi
    add eax, edx
    jc .fail

.next_code:
    test ecx, ecx
    jz .finish

    movzx eax, byte [esi]
    inc esi
    dec ecx

    ; ebx = 游程长度，范围 1～16
    mov ebx, eax
    shr ebx, 4
    inc ebx

    ; value = 当前半字节值
    and eax, 0x0F
    mov [ebp - 12], eax

.emit:
    cmp dword [ebp - 8], 0
    jne .emit_low

    ; 当前半字节作为高四位，暂存
    mov eax, [ebp - 12]
    shl eax, 4
    mov [ebp - 4], eax
    mov dword [ebp - 8], 1
    jmp .next_nibble

.emit_low:
    ; 拼成完整字节之前，检查输出空间
    test edx, edx
    jz .fail

    mov eax, [ebp - 4]
    or eax, [ebp - 12]

    mov [edi], al
    inc edi
    dec edx

    mov dword [ebp - 8], 0

.next_nibble:
    dec ebx
    jnz .emit
    jmp .next_code

.finish:
    ; 输入处理完后，不允许残留半个字节
    cmp dword [ebp - 8], 0
    jne .fail

    ; 输出必须恰好达到 original_size
    test edx, edx
    jnz .fail

    mov eax, 1
    jmp .return

.fail:
    xor eax, eax

.return:
    pop edi
    pop esi
    pop ebx

    mov esp, ebp
    pop ebp
    ret

align 4, db 0
stub_end:

    