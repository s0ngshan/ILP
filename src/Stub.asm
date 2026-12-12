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
PH_VIRTUAL_PROTECT_IAT      equ 44
PH_LOAD_LIBRARY_IAT   equ 48
PH_GET_PROC_ADDRESS_IAT     equ 52
PH_FLUSH_CACHE_IAT    equ 56
PH_EXIT_PROCESS_IAT   equ 60
PH_ORIGINAL_IMPORT_RVA      equ 32
PH_ORIGINAL_IMPORT_SIZE     equ 36

IMPORT_DESCRIPTOR_SIZE      equ 20

BOOTSTRAP_API_COUNT   equ 5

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
    push dword 0               ; 预留最终转交地址
    pushfd
    pushad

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
    ; 五个 API 槽位 RVA 在包头中连续排列
    lea ebp, [esi + PH_VIRTUAL_PROTECT_IAT]
    mov ecx, BOOTSTRAP_API_COUNT

.check_api_slot:
    ; eax = 当前 IAT 槽位的 RVA
    mov eax, [ebp]

    ; 转换成相对 .ILP 开头的偏移
    sub eax, [esi + PH_STUB_RVA]
    jc .invalid_header

    ; 当前布局中，槽位不能落入 Stub 或包头
    cmp eax, stub_end - _start + PACK_HEADER_SIZE
    jb .invalid_header

    ; PE32 IAT 槽位按四字节对齐
    test eax, 3
    jnz .invalid_header

    ; 检查完整的四字节槽位能否放进 payload
    mov edi, [esi + PH_PAYLOAD_SIZE]
    sub edi, 4
    jc .invalid_header

    cmp eax, edi
    ja .invalid_header

    add ebp, 4
    dec ecx
    jnz .check_api_slot

.api_slots_checked:
    ; 重新取得记录数量
    mov ecx, [esi + PH_SECTION_COUNT]

    ; 重新取得第一条记录的地址
    mov edi, [esi + PH_RECORDS_OFFSET]
    add edi, ebx
    jc .invalid_header

.restore_loop:
    test ecx, ecx
    jz .sections_restored

        ; 保存外层循环状态
    push ecx
    push edx

    ; 为当前节预留三个局部变量
    sub esp, 12
    mov ebp, esp

    ; [ebp+0]  目标地址
    ; [ebp+4]  恢复长度
    ; [ebp+8]  VirtualProtect 写回的旧权限
    ; [ebp+12] 保存的模块基址 edx
    ; [ebp+16] 保存的记录数量 ecx

    mov eax, [edi + SR_DESTINATION_RVA]
    add eax, edx
    jc .restore_failed
    mov [ebp], eax

    mov eax, [edi + SR_ORIGINAL_SIZE]
    mov [ebp + 4], eax

    mov dword [ebp + 8], 0

    ; eax = VirtualProtect 的 IAT 槽位地址
    mov eax, [esi + PH_VIRTUAL_PROTECT_IAT]
    add eax, edx
    jc .restore_failed

    ; 参数从右向左压栈
    lea edx, [ebp + 8]
    push edx                    ; &old_protection
    push dword 0x04             ; PAGE_READWRITE
    push dword [ebp + 4]        ; size
    push dword [ebp]            ; address

    call dword [eax]

    ; VirtualProtect 返回后已经清理四个参数
    test eax, eax
    jz .restore_failed

    ; API 可以修改 edx，恢复模块基址
    mov edx, [ebp + 12]

.section_writable:
    ; rle_decode(source, compressed_size, destination, original_size)
    ; 参数从右向左压栈
    push dword [ebp + 4]                 ; original_size
    push dword [ebp]                     ; destination
    push dword [edi + SR_COMPRESSED_SIZE]

    mov eax, [edi + SR_SOURCE_OFFSET]
    add eax, ebx
    jc .restore_failed
    push eax                            ; source

    call rle_decode

    ; rle_decode 使用调用者清理参数的约定
    add esp, 16

    test eax, eax
    jz .restore_failed

    ; 解压函数可以修改 edx，所以从栈中取得模块基址
    mov eax, [esi + PH_VIRTUAL_PROTECT_IAT]
    add eax, [ebp + 12]
    jc .restore_failed

    ; 再次调用 VirtualProtect，恢复之前的权限
    ; 复用 [ebp+8] 接收本次调用返回的旧权限
    lea edx, [ebp + 8]
    push edx                            ; &temporary_old_protection
    push dword [ebp + 8]                 ; 第一次调用保存的权限
    push dword [ebp + 4]                 ; size
    push dword [ebp]                     ; address

    call dword [eax]

    test eax, eax
    jz .restore_failed

    ; 成功路径：释放本轮局部空间，恢复外层循环状态
    mov esp, ebp
    add esp, 12
    pop edx
    pop ecx

    ; 处理下一条记录
    add edi, SECTION_RECORD_SIZE
    dec ecx
    jmp .restore_loop

.restore_failed:
    ; 释放局部空间，恢复本轮保存的状态
    mov esp, ebp
    add esp, 12
    pop edx
    pop ecx
    jmp .invalid_header

.sections_restored:
    mov eax, [esi + PH_ORIGINAL_IMPORT_RVA]
    mov ecx, [esi + PH_ORIGINAL_IMPORT_SIZE]

    ; 没有原导入表时，地址和大小都应为零
    test eax, eax
    jnz .has_original_imports

    test ecx, ecx
    jnz .invalid_header

    jmp .imports_restored

.has_original_imports:
    ; 至少容纳一个导入描述符
    cmp ecx, IMPORT_DESCRIPTOR_SIZE
    jb .invalid_header

    ; 检查导入目录 RVA 和长度
    cmp eax, [esi + PH_ORIGINAL_IMAGE_SIZE]
    ja .invalid_header

    mov ebp, [esi + PH_ORIGINAL_IMAGE_SIZE]
    sub ebp, eax
    cmp ecx, ebp
    ja .invalid_header

    ; edi = 第一个原导入描述符的地址
    add eax, edx
    jc .invalid_header
    mov edi, eax

    ; ebp = 导入目录结束地址，不包含该地址
    mov ebp, edi
    add ebp, ecx
    jc .invalid_header

.import_directory_ready:

.dll_descriptor_loop:
    ; edi = 当前描述符地址
    ; ebp = 导入目录结束地址

    ; 每次读取前，确认还能容纳完整的 20 字节描述符
    mov eax, ebp
    sub eax, edi
    jc .invalid_header

    cmp eax, IMPORT_DESCRIPTOR_SIZE
    jb .invalid_header

    ; 全零描述符表示导入描述符数组结束
    mov eax, [edi]
    or eax, [edi + 4]
    or eax, [edi + 8]
    or eax, [edi + 12]
    or eax, [edi + 16]
    jz .imports_restored

    ; 有效描述符必须有 DLL 名称和 IAT
    cmp dword [edi + 12], 0
    je .invalid_header

    cmp dword [edi + 16], 0
    je .invalid_header

    ; eax = DLL 名称 RVA
    mov eax, [edi + 12]

    ; 至少要能读取一个名称字节
    cmp eax, [esi + PH_ORIGINAL_IMAGE_SIZE]
    jae .invalid_header

    ; ecx = 名称起点到原映像末尾的剩余长度
    mov ecx, [esi + PH_ORIGINAL_IMAGE_SIZE]
    sub ecx, eax

    ; eax = DLL 名称实际地址
    add eax, edx
    jc .invalid_header

    ; DLL 名称不能为空字符串
    cmp byte [eax], 0
    je .invalid_header

.scan_dll_name:
    ; 必须在允许范围内找到字符串终止符
    test ecx, ecx
    jz .invalid_header

    cmp byte [eax], 0
    je .dll_name_ready

    inc eax
    dec ecx
    jmp .scan_dll_name

.dll_name_ready:
    ; 为当前 DLL 建立处理上下文
    push ebp                    ; 保存导入目录结束地址
    push edx                    ; 保存原程序模块基址
    sub esp, 16
    mov ebp, esp

    ; [ebp+0]  当前 DLL 的模块句柄
    ; [ebp+4]  后续使用的函数查找表指针
    ; [ebp+8]  后续使用的 IAT 写入指针
    ; [ebp+12] 后续使用的临时变量
    ; [ebp+16] 保存的原程序模块基址
    ; [ebp+20] 保存的导入目录结束地址

    xor eax, eax
    mov [ebp], eax
    mov [ebp + 4], eax
    mov [ebp + 8], eax
    mov [ebp + 12], eax

    ; 重新计算 DLL 名称起始地址
    mov eax, [edi + 12]
    add eax, [ebp + 16]
    jc .import_failed

    ; ecx = LoadLibraryA 的 IAT 槽位地址
    mov ecx, [esi + PH_LOAD_LIBRARY_IAT]
    add ecx, [ebp + 16]
    jc .import_failed

    push eax                    ; DLL 名称地址
    call dword [ecx]

    ; LoadLibraryA 返回后已清理一个参数
    test eax, eax
    jz .import_failed

    ; 保存返回的 DLL 模块句柄
    mov [ebp], eax

    ; API 可以修改 edx，恢复原程序模块基址
    mov edx, [ebp + 16]

.dll_loaded:
    ; 优先使用 OriginalFirstThunk
    mov eax, [edi]
    test eax, eax
    jnz .lookup_selected

    ; OriginalFirstThunk 为零时，回退到 FirstThunk
    mov eax, [edi + 16]

.lookup_selected:
    ; 保存函数查找表的实际地址
    add eax, [ebp + 16]
    jc .import_failed
    mov [ebp + 4], eax

    ; IAT 写入位置始终来自 FirstThunk
    mov eax, [edi + 16]
    add eax, [ebp + 16]
    jc .import_failed
    mov [ebp + 8], eax

.thunk_loop:
    ; 最大合法起始 RVA = 原映像大小 - 4
    mov ecx, [esi + PH_ORIGINAL_IMAGE_SIZE]
    sub ecx, 4
    jc .import_failed

    ; 检查当前查找项能否完整读取四字节
    mov eax, [ebp + 4]
    sub eax, [ebp + 16]
    jc .import_failed

    cmp eax, ecx
    ja .import_failed

    ; 检查当前 IAT 槽位能否容纳四字节
    mov eax, [ebp + 8]
    sub eax, [ebp + 16]
    jc .import_failed

    cmp eax, ecx
    ja .import_failed

    ; eax = 当前导入项的内容
    mov eax, [ebp + 4]
    mov eax, [eax]

    ; 零条目表示当前 DLL 的函数列表结束
    test eax, eax
    jz .dll_imports_done

.thunk_ready:
    ; eax = 当前查找项的内容
    test eax, 0x80000000
    jnz .import_by_ordinal

    ; 名称导入：eax 指向 Hint/Name 的 RVA
    ; 至少需要两字节 Hint 和一个名称字节
    mov ecx, [esi + PH_ORIGINAL_IMAGE_SIZE]
    sub ecx, 3
    jc .import_failed

    cmp eax, ecx
    ja .import_failed

    ; 跳过两字节 Hint，得到名称 RVA
    add eax, 2

    ; edx = 名称起点到原映像末尾的剩余长度
    mov edx, [esi + PH_ORIGINAL_IMAGE_SIZE]
    sub edx, eax

    ; 转换为名称实际地址
    add eax, [ebp + 16]
    jc .import_failed

    ; 临时保存名称起始地址
    mov [ebp + 12], eax

    ; 函数名不能为空
    cmp byte [eax], 0
    je .import_failed

.scan_function_name:
    test edx, edx
    jz .import_failed

    cmp byte [eax], 0
    je .function_name_ready

    inc eax
    dec edx
    jmp .scan_function_name

.function_name_ready:
    ; 扫描结束时 eax 指向终止符，重新取得名称起点
    mov eax, [ebp + 12]
    jmp .resolve_import

.import_by_ordinal:
    ; 除最高位标志和低十六位序号外，其余位应为零
    test eax, 0x7FFF0000
    jnz .import_failed

    ; GetProcAddress 的序号参数要求高十六位为零
    and eax, 0xFFFF

.resolve_import:
    ; eax = 函数名地址，或者低十六位函数序号
    mov ecx, [esi + PH_GET_PROC_ADDRESS_IAT]
    add ecx, [ebp + 16]
    jc .import_failed

    ; GetProcAddress(module_handle, name_or_ordinal)
    push eax
    push dword [ebp]
    call dword [ecx]

    test eax, eax
    jz .import_failed

    ; 保存解析结果，后续修改 IAT 权限时会用到
    mov [ebp + 12], eax

.function_resolved:
    ; 第一版要求 IAT 槽位四字节对齐
    ; 保证四字节写入不会跨越页边界
    test dword [ebp + 8], 3
    jnz .import_failed

    ; 临时空间，位于现有 DLL 上下文下方
    sub esp, 8

    ; [ebp-4] 修改前的权限
    ; [ebp-8] 恢复权限时使用的临时输出
    mov dword [ebp - 4], 0
    mov dword [ebp - 8], 0

    ; 临时开放当前 IAT 槽位的写入权限
    mov eax, [esi + PH_VIRTUAL_PROTECT_IAT]
    add eax, [ebp + 16]
    jc .import_failed

    lea ecx, [ebp - 4]
    push ecx
    push dword 0x04                  ; PAGE_READWRITE
    push dword 4                     ; 一个 PE32 IAT 槽位
    push dword [ebp + 8]

    call dword [eax]

    test eax, eax
    jz .import_failed

    ; 写入 GetProcAddress 返回的真实函数地址
    mov eax, [ebp + 12]
    mov ecx, [ebp + 8]
    mov [ecx], eax

    ; 恢复槽位所在页面原来的权限
    mov eax, [esi + PH_VIRTUAL_PROTECT_IAT]
    add eax, [ebp + 16]
    jc .import_failed

    lea ecx, [ebp - 8]
    push ecx
    push dword [ebp - 4]
    push dword 4
    push dword [ebp + 8]

    call dword [eax]

    test eax, eax
    jz .import_failed

    ; 释放本次 IAT 写入的临时空间
    add esp, 8

    ; 推进查找表和 IAT，处理下一个函数
    add dword [ebp + 4], 4
    jc .import_failed

    add dword [ebp + 8], 4
    jc .import_failed

    jmp .thunk_loop

.dll_imports_done:
    ; 当前 DLL 的全部函数已经处理完
    mov esp, ebp
    add esp, 16

    pop edx                         ; 原程序模块基址
    pop ebp                         ; 导入目录结束地址

    ; 推进到下一个 DLL 描述符
    add edi, IMPORT_DESCRIPTOR_SIZE
    jc .invalid_header

    jmp .dll_descriptor_loop

.import_failed:
    ; 释放当前 DLL 的处理上下文
    mov esp, ebp
    add esp, 16
    pop edx
    pop ebp
    jmp .invalid_header

.imports_restored:
    ; 检查原入口 RVA 的基本范围
    mov eax, [esi + PH_ORIGINAL_ENTRY]
    test eax, eax
    jz .invalid_header

    cmp eax, [esi + PH_ORIGINAL_IMAGE_SIZE]
    jae .invalid_header

    ; 原入口实际地址 = 模块基址 + 原入口 RVA
    add eax, edx
    jc .invalid_header

    ; 保存到入口处预留的位置
    mov [esp + 36], eax

    ; eax = FlushInstructionCache 的 IAT 槽位地址
    mov eax, [esi + PH_FLUSH_CACHE_IAT]
    add eax, edx
    jc .invalid_header

    ; FlushInstructionCache(
    ;     当前进程伪句柄,
    ;     原映像基址,
    ;     原映像大小
    ; )
    push dword [esi + PH_ORIGINAL_IMAGE_SIZE]
    push edx
    push dword -1

    call dword [eax]

    test eax, eax
    jz .invalid_header

    ; API 已清理三个参数
    ; 恢复原始寄存器与标志
    popad
    popfd

    ; 取出预留的原入口地址，转交执行
    ret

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

    