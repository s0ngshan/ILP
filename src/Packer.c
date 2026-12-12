#include "Packer.h"
#include "Compress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 需要导入的api
static const char *const bootstrap_api_names[
    PACKER_BOOTSTRAP_API_COUNT
] = {
    "VirtualProtect",
    "LoadLibraryA",
    "GetProcAddress",
    "FlushInstructionCache",
    "ExitProcess"
};

// 对齐
static int align_up_u32(
    uint64_t value,
    uint32_t alignment,
    uint32_t *result
){
    if (result == NULL ||
        alignment == 0||
        value > UINT32_MAX){
            return 0;
        }
    
    uint64_t aligned = ((value + alignment - 1) / alignment) * alignment;  // 向上对齐

    if (aligned > UINT32_MAX){
        return 0;
    }

    *result = (uint32_t)aligned;
    return 1;
}

// 检查范围是否在总大小内
static int range_fits(
    size_t offset,
    size_t length,
    size_t total_size
){
    return offset <= total_size &&
           length <= total_size - offset;
}

// 检查是否有空间添加新的节头
int packer_check_header_space(
    const PE_File *file,
    const PE32_Info *info,
    size_t *new_header_offset
){
    // 检查参数
    if (file == NULL || info == NULL || new_header_offset == NULL){
        fprintf(stderr,"Invalid arguments\n");
        return EXIT_FAILURE;
    }

    // 检查节数是否超过限制
    if (info->file_header.NumberOfSections >= 96){
        fprintf(stderr,"Too many sections, cannot add new section\n");
        return EXIT_FAILURE;
    }

    // 计算新节头位置
    size_t section_count = info->file_header.NumberOfSections;

    size_t offset = info->section_table_offset + section_count * sizeof(IMAGE_SECTION_HEADER);

    // 找到最小PointerToRawData
    size_t first_raw_offset = file->size;

    for (size_t i = 0;i < section_count;i++){
        IMAGE_SECTION_HEADER section;

        size_t position = info->section_table_offset + i * sizeof(section);

        memcpy(&section,file->data + position,sizeof(section));

        if (section.SizeOfRawData != 0 &&
            section.PointerToRawData < first_raw_offset){
                first_raw_offset = section.PointerToRawData;
            }
    }

    // 检查新节头边界
    size_t limit = file->size;

    if (info->optional_header.SizeOfHeaders < limit){
        limit = info->optional_header.SizeOfHeaders;
    }

    if (first_raw_offset < limit){
        limit = first_raw_offset;
    }

    if (offset > limit ||
        sizeof(IMAGE_SECTION_HEADER) > limit - offset){
        fprintf(stderr,"No space for another section header\n");
        return EXIT_FAILURE;
    }

    // 检查字节是否为0
    for (size_t i = offset;i < offset + sizeof(IMAGE_SECTION_HEADER);i++){
        if (file->data[i] != 0){
            fprintf(stderr,"Space for new section header has been used\n");
            return EXIT_FAILURE;
        }
    }

    *new_header_offset = offset;
    return EXIT_SUCCESS;
}

// 规划新节布局
int packer_plan_section(
    const PE_File *file,
    const PE32_Info *info,
    size_t payload_size,
    Packer_Layout *layout
){
    if (file == NULL || info == NULL || layout == NULL || payload_size == 0){
        fprintf(stderr,"Invalid arguments\n");
        return EXIT_FAILURE;
    }

    uint32_t file_alignment = info->optional_header.FileAlignment;           // 磁盘对齐
    uint32_t section_alignment = info->optional_header.SectionAlignment;     // 内存对齐

    if (file_alignment < 0x200 || file_alignment > 0x10000 ||
        (file_alignment & (file_alignment -1)) != 0 ||                       // 必须为2的幂
        section_alignment < 0x1000 || section_alignment < file_alignment ||
        (section_alignment & (section_alignment - 1)) != 0){
        fprintf(stderr,"Unsupported PE alignment\n");
        return EXIT_FAILURE;
    }

    // 找到内存中最后一个节的结束地址
    uint64_t image_end = info->optional_header.SizeOfImage;

    for (size_t i = 0;i < info->file_header.NumberOfSections;i++){
        IMAGE_SECTION_HEADER section;

        size_t offset = info->section_table_offset + i * sizeof(section);

        memcpy(&section,file->data + offset,sizeof(section));

        uint64_t span = section.Misc.VirtualSize;

        if (span < section.SizeOfRawData){
            span = section.SizeOfRawData;
        }

        uint64_t end = (uint64_t)section.VirtualAddress + span;

        if (end > image_end){
            image_end = end;
        }
    }

    // 计算布局
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t new_rva;
    uint32_t new_image_size;

    // 文件对齐后是否越界
    if (!align_up_u32((uint64_t)file->size,file_alignment,&raw_offset) ||
        !align_up_u32((uint64_t)payload_size,file_alignment,&raw_size)){
        fprintf(stderr,"Raw section layout exceeds PE32 limits\n");
        return EXIT_FAILURE;
    }

    // 内存对齐后是否越界
    if (!align_up_u32(image_end,section_alignment,&new_rva)){
        fprintf(stderr,"Section RVA exceeds PE32 limits\n");
        return EXIT_FAILURE;
    }

    // 计算新的SizeOfImage大小
    uint64_t section_span = payload_size;

    if ((uint64_t)raw_size > section_span){
        section_span = raw_size;
    }

    uint64_t new_section_end = (uint64_t)new_rva + section_span;

    if (!align_up_u32(new_section_end,section_alignment,&new_image_size)){
        fprintf(stderr,"SizeOfImage exceeds PE32 limits\n");
        return EXIT_FAILURE;
    }

    // 检查并输出
    uint64_t total_size = (uint64_t)raw_offset + raw_size;

    if (total_size > UINT32_MAX || total_size > SIZE_MAX){
        fprintf(stderr,"Output file size exceeds limits\n");
        return EXIT_FAILURE;
    }

    Packer_Layout result = {0};

    result.raw_offset = raw_offset;
    result.raw_size = raw_size;
    result.rva = new_rva;
    result.image_size = new_image_size;
    result.output_size = (size_t)total_size;

    *layout = result;
    return EXIT_SUCCESS;
}

// 添加新节
int packer_add_section(
    const PE_File *file,
    const PE32_Info *info,
    const unsigned char *payload,
    size_t payload_size,
    PE_File *output
){
    if (file == NULL || info == NULL || payload == NULL ||
        output == NULL || payload_size == 0 || file == output){
        fprintf(stderr,"Invalid arguments\n");
        return EXIT_FAILURE;
    }
    
    if (file->data == NULL ||output->data != NULL || output->size != 0) {
        fprintf(stderr, "Invalid input or nonempty output\n");
        return EXIT_FAILURE;
    }

    size_t new_header_offset = 0;
    Packer_Layout layout = {0};

    if (packer_check_header_space(file,info,&new_header_offset) != EXIT_SUCCESS){
        return EXIT_FAILURE;
    }

    if (packer_plan_section(file,info,payload_size,&layout) != EXIT_SUCCESS){
        return EXIT_FAILURE;
    }

    // 按照layout大小分配缓冲区
    unsigned char *buffer = calloc(1,layout.output_size);

    if (buffer == NULL){
        fprintf(stderr,"Failed to allocate output buffer\n");
        return EXIT_FAILURE;
    }

    memcpy(buffer,file->data,file->size);

    memcpy(buffer + layout.raw_offset,payload,payload_size);

    // 构造并写入新节头
    IMAGE_SECTION_HEADER section = {0};

    memcpy(section.Name,".ILP",4);

    section.Misc.VirtualSize = (DWORD)payload_size;
    section.VirtualAddress = layout.rva;
    section.SizeOfRawData = layout.raw_size;
    section.PointerToRawData = layout.raw_offset;
    // 标记新节头
    section.Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    memcpy(buffer + new_header_offset,&section,sizeof(section));

    IMAGE_FILE_HEADER file_header = info->file_header;
    IMAGE_OPTIONAL_HEADER32 optional_header = info->optional_header;

    uint64_t initialized_size = (uint64_t)optional_header.SizeOfInitializedData + layout.raw_size;

    if (initialized_size > UINT32_MAX){
        fprintf(stderr,"SizeOfInitializedData exceeds PE32 limits\n");
        free(buffer);
        return EXIT_FAILURE;
    }

    ++file_header.NumberOfSections;

    optional_header.SizeOfImage = layout.image_size;
    optional_header.SizeOfInitializedData = (DWORD)initialized_size;

    optional_header.CheckSum = 0;

    memcpy(buffer + info->file_header_offset,&file_header,sizeof(file_header));

    memcpy(buffer + info->optional_header_offset,&optional_header,sizeof(optional_header));

    output->data = buffer;
    output->size = layout.output_size;

    return EXIT_SUCCESS;
}

int packer_add_stub(
    const PE_File *file,
    const PE32_Info *info,
    const PE_File *stub,
    PE_File *output
){
    if (file == NULL || info == NULL || stub == NULL ||
        output == NULL || file == output || stub == output){
        fprintf(stderr,"Invalid arguments\n");
        return EXIT_FAILURE;
    }

    if (file->data == NULL || stub->data == NULL ||
        output->data != NULL || output->size != 0){
        fprintf(stderr,"Invalid input or nonempty output\n");
        return EXIT_FAILURE;
    }

    const unsigned char expected[] = {0xE9,0x00,0x00,0x00,0x00};

    if (stub->size != sizeof(expected) || memcmp(stub->data,expected,sizeof(expected)) != 0){
        fprintf(stderr,"Invalid jump Stub template\n");
        return EXIT_FAILURE;
    }

    PE_File candidate = {0};

    if (packer_add_section(file,info,stub->data,stub->size,&candidate) != EXIT_SUCCESS){
        return EXIT_FAILURE;
    }

    size_t header_offset = info->section_table_offset +
                            (size_t)info->file_header.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);

    IMAGE_SECTION_HEADER section = {0};
    memcpy(&section,candidate.data + header_offset,sizeof(section));

    // 构造相对偏移
    uint32_t displacement = info->optional_header.AddressOfEntryPoint - (section.VirtualAddress + 5u);

    unsigned char *code = candidate.data + section.PointerToRawData;

    code[1] = (unsigned char)displacement;
    code[2] = (unsigned char)(displacement >> 8);
    code[3] = (unsigned char)(displacement >> 16);
    code[4] = (unsigned char)(displacement >> 24);

    // 修改新节权限
    section.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    IMAGE_OPTIONAL_HEADER32 optional_header = {0};
    memcpy(&optional_header,candidate.data + info->optional_header_offset,sizeof(optional_header));

    uint64_t code_size = (uint64_t)info->optional_header.SizeOfCode + section.SizeOfRawData;

    if (code_size > UINT32_MAX){
        fprintf(stderr,"SizeOfCode exceeds PE32 limits\n");
        pe_free_file(&candidate);
        return EXIT_FAILURE;
    }

    optional_header.SizeOfInitializedData = info->optional_header.SizeOfInitializedData;

    optional_header.SizeOfCode = (DWORD)code_size;
    optional_header.AddressOfEntryPoint = section.VirtualAddress;

    memcpy(candidate.data + header_offset,&section,sizeof(section));

    memcpy(candidate.data + info->optional_header_offset,&optional_header,sizeof(optional_header));

    *output = candidate;
    return EXIT_SUCCESS;
}

int packer_prepare_section(
    const PE_File *file,
    const PE32_Info *info,
    Packer_Compressed_Set *output
){
    if (file == NULL || info == NULL || output == NULL ||
        file->data == NULL || output->count != 0){
        fprintf(stderr,"Invalid arguments\n");
        return EXIT_FAILURE;
    }

    Packer_Compressed_Set prepared = {0};
    IMAGE_DATA_DIRECTORY resource = {0};

    if (info->optional_header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_RESOURCE){
        resource = info->optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    }

    if ((resource.VirtualAddress == 0) != (resource.Size == 0)){
        fprintf(stderr,"Invalid resource directory\n");
        return EXIT_FAILURE;
    }

    for (size_t i = 0;i < info->file_header.NumberOfSections;++i){
        IMAGE_SECTION_HEADER section;

        size_t offset = info->section_table_offset + i * sizeof(section);

        memcpy(&section,file->data + offset,sizeof(section));

        if (section.SizeOfRawData == 0){
            continue;
        }

        uint64_t span = section.Misc.VirtualSize;

        if (span < section.SizeOfRawData){
            span = section.SizeOfRawData;
        }

        uint64_t section_begin = section.VirtualAddress;
        uint64_t section_end = section_begin + span;

        uint64_t resource_begin = resource.VirtualAddress;
        uint64_t resource_end = resource_begin + resource.Size;

        if (resource.VirtualAddress != 0 &&
            resource_begin >= section_begin && resource_begin < section_end){
            if (resource_end > section_end){
                fprintf(stderr,"Resource directory crosses section boundary\n");
                goto fail;
            }

            continue;
        }

        size_t raw_offset = section.PointerToRawData;
        size_t raw_size = section.SizeOfRawData;

        if (raw_offset > file->size || raw_size > file->size - raw_offset){
            fprintf(stderr,"Invalid section raw data range\n");
            goto fail;
        }

        // 确认记录数组还有空间
        if (prepared.count >= PACKER_MAX_SECTIONS){
            fprintf(stderr,"Too many compressed sections\n");
            goto fail;
        }

        // 计算压缩缓冲区容量，避免乘法溢出
        if (raw_size > SIZE_MAX / 2){
            fprintf(stderr,"Compressed buffer size overflow\n");
            goto fail;
        }

        size_t capacity = raw_size * 2;

        // 取得当前条目并分配缓冲区
        Packer_Compressed_Section *item = &prepared.items[prepared.count];

        item->compressed.data = malloc(capacity);

        if (item->compressed.data == NULL){
            fprintf(stderr,"Failed to allocate compression buffer\n");
            goto fail;
        }

        ++prepared.count;

        // 压缩原节数据
        size_t compressed_size = 0;

        if (rle_compress(
                file->data + raw_offset,
                raw_size,
                item->compressed.data,
                capacity,
                &compressed_size) != EXIT_SUCCESS){
            fprintf(stderr,"Failed to compress section\n");
            goto fail;
        }

        if (compressed_size > UINT32_MAX){
            fprintf(stderr,"Compressed section size exceeds PE32 limits\n");
            goto fail;
        }

        // 保存实际长度和恢复记录
        item->compressed.size = compressed_size;

        item->record.source_offset = 0;
        item->record.compressed_size = (uint32_t)compressed_size;
        item->record.destination_rva = section.VirtualAddress;
        item->record.original_size = section.SizeOfRawData;
        item->record.characteristics = section.Characteristics;
    }

    *output = prepared;
    return EXIT_SUCCESS;

fail:
    packer_free_section(&prepared);
    return EXIT_FAILURE;
}

void packer_free_section(Packer_Compressed_Set *set){
    if (set == NULL){
        return;
    }

    for (size_t i = 0;i < set->count;++i){
        pe_free_file(&set->items[i].compressed);
    }

    memset(set,0,sizeof(*set));
}

int packer_build_payload(
    const PE32_Info *info,
    const PE_File *stub,
    const Packer_Compressed_Set *sections,
    PE_File *output,
    Packer_Import_Layout *imports
){
    if (info == NULL || stub == NULL || sections == NULL ||
        output == NULL || imports == NULL || stub == output) {
        fprintf(stderr, "Invalid arguments\n");
        return EXIT_FAILURE;
    }

    if (stub->data == NULL || stub->size == 0 || output->data != NULL ||
        output->size != 0 || sections->count > PACKER_MAX_SECTIONS){
        fprintf(stderr,"Invalid payload input or nonempty output\n");
        return EXIT_FAILURE;
    }

    uint32_t meta_offset = 0;

    if (!align_up_u32((uint64_t)stub->size,4u,&meta_offset)){
        fprintf(stderr,"Stub size exceeds format limits\n");
        return EXIT_FAILURE;
    }

    uint64_t records_offset = (uint64_t)meta_offset + sizeof(ILP_Pack_Header);

    uint64_t data_offset = records_offset + (uint64_t)sections->count * sizeof(ILP_Section_Record);

    if (data_offset > UINT32_MAX || data_offset > SIZE_MAX){
        fprintf(stderr,"Payload size exceeds format limits\n");
        return EXIT_FAILURE;
    }

    uint64_t total_size = data_offset;

    for (size_t i = 0;i < sections->count;++i){
        const Packer_Compressed_Section *item = &sections->items[i];

        if (item->compressed.data == NULL || item->compressed.size == 0 ||
            item->compressed.size != item->record.compressed_size || item->record.original_size == 0){
            fprintf(stderr,"Invalid compressed section %zu\n",i);
            return EXIT_FAILURE;
        }

        if ((uint64_t)item->compressed.size > (uint64_t)UINT32_MAX - total_size){
            fprintf(stderr,"Payload size exceeds format limits\n");
            return EXIT_FAILURE;
        }

        total_size += (uint64_t)item->compressed.size;
    }

    if (total_size > SIZE_MAX){
        fprintf(stderr,"Payload size exceeds format limits\n");
        return EXIT_FAILURE;
    }

    Packer_Import_Layout planned_imports = {0};

    if (packer_plan_bootstrap_imports(
            (size_t)total_size,
            &planned_imports
        ) != EXIT_SUCCESS) {
        return EXIT_FAILURE;
    }

    size_t payload_size = (size_t)planned_imports.end_offset;

    unsigned char *buffer = calloc(1,payload_size);

    if (buffer == NULL){
        fprintf(stderr,"Failed to allocate payload buffer\n");
        return EXIT_FAILURE;
    }

    ILP_Pack_Header header = {0};

    header.magic = ILP_PACK_MAGIC;
    header.version = ILP_PACK_VERSION;
    header.header_size = (uint32_t)sizeof(header);
    header.original_entry_rva = info->optional_header.AddressOfEntryPoint;
    header.section_count = (uint32_t)sections->count;
    header.records_offset = (uint32_t)records_offset;
    header.payload_size = (uint32_t)payload_size;
    header.original_image_size = info->optional_header.SizeOfImage;

    if (info->optional_header.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT){
        IMAGE_DATA_DIRECTORY imports = info->optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

        header.original_import_rva = imports.VirtualAddress;
        header.original_import_size = imports.Size;
    }

    memcpy(buffer,stub->data,stub->size);

    size_t cursor = (size_t)data_offset;

    for (size_t i = 0;i < sections->count;++i){
        const Packer_Compressed_Section *item = &sections->items[i];

        // 复制记录
        ILP_Section_Record record = item->record;
        record.source_offset = (uint32_t)cursor;

        size_t record_offset = (size_t)records_offset + i * sizeof(record);

        memcpy(buffer + record_offset,&record,sizeof(record));
        memcpy(buffer + cursor,item->compressed.data,item->compressed.size);

        cursor += item->compressed.size;
    }

    memcpy(
        buffer + planned_imports.dll_name_offset,
        "KERNEL32.dll",
        sizeof("KERNEL32.dll")
    );

    for (size_t i = 0; i < PACKER_BOOTSTRAP_API_COUNT; ++i) {
        size_t name_offset =
            (size_t)planned_imports.hint_name_offsets[i]
            + sizeof(uint16_t);

        memcpy(
            buffer + name_offset,
            bootstrap_api_names[i],
            strlen(bootstrap_api_names[i]) + 1u
        );
    }

    memcpy(buffer + meta_offset,&header,sizeof(header));

    output->data = buffer;
    output->size = payload_size;
    *imports = planned_imports;

    return EXIT_SUCCESS;
}

int packer_plan_bootstrap_imports(
    size_t start_offset,
    Packer_Import_Layout *layout
){
    if (layout == NULL) {
        fprintf(stderr, "Invalid import layout argument\n");
        return EXIT_FAILURE;
    }

    Packer_Import_Layout planned = {0};

    /* 一个 DLL 描述符，加一个全零终止描述符 */
    if (!align_up_u32(
            (uint64_t)start_offset,
            4u,
            &planned.descriptors_offset)) {
        goto size_error;
    }

    uint64_t cursor =
        (uint64_t)planned.descriptors_offset
        + 2u * sizeof(IMAGE_IMPORT_DESCRIPTOR);

    /* ILT：五个函数条目，加一个零终止项 */
    if (!align_up_u32(cursor, 4u, &planned.lookup_offset)) {
        goto size_error;
    }

    cursor = (uint64_t)planned.lookup_offset
           + (PACKER_BOOTSTRAP_API_COUNT + 1u)
             * sizeof(uint32_t);

    /* IAT：同样是六个 PE32 条目 */
    if (!align_up_u32(cursor, 4u, &planned.iat_offset)) {
        goto size_error;
    }

    cursor = (uint64_t)planned.iat_offset
           + (PACKER_BOOTSTRAP_API_COUNT + 1u)
             * sizeof(uint32_t);

    /* DLL 名称无需额外对齐，但保存偏移前要检查范围 */
    if (cursor > UINT32_MAX) {
        goto size_error;
    }

    planned.dll_name_offset = (uint32_t)cursor;

    /* sizeof 包含字符串末尾的 '\0' */
    cursor += sizeof("KERNEL32.dll");

    /* 每个 Hint/Name 项按两字节对齐 */
    for (size_t i = 0; i < PACKER_BOOTSTRAP_API_COUNT; ++i) {
        if (!align_up_u32(
                cursor,
                2u,
                &planned.hint_name_offsets[i])) {
            goto size_error;
        }

        cursor = (uint64_t)planned.hint_name_offsets[i]
               + sizeof(uint16_t)
               + strlen(bootstrap_api_names[i])
               + 1u;
    }

    if (cursor > UINT32_MAX || cursor > SIZE_MAX) {
        goto size_error;
    }

    planned.end_offset = (uint32_t)cursor;

    *layout = planned;
    return EXIT_SUCCESS;

size_error:
    fprintf(stderr, "Bootstrap import layout exceeds size limits\n");
    return EXIT_FAILURE;
}

int packer_write_bootstrap_imports(
    PE_File *payload,
    const Packer_Import_Layout *imports,
    uint32_t section_rva,
    ILP_Pack_Header *header
){
    if (payload == NULL || imports == NULL || header == NULL) {
        fprintf(stderr, "Invalid bootstrap import arguments\n");
        return EXIT_FAILURE;
    }

    if (payload->data == NULL ||
        payload->size == 0 ||
        payload->size > UINT32_MAX ||
        imports->end_offset != payload->size) {
        fprintf(stderr, "Invalid bootstrap import payload\n");
        return EXIT_FAILURE;
    }

    uint64_t end_rva = (uint64_t)section_rva + (uint64_t)payload->size;

    if (end_rva > UINT32_MAX) {
        fprintf(stderr, "Bootstrap import RVA range exceeds PE32 limits\n");
        return EXIT_FAILURE;
    }

    size_t descriptor_bytes =2u * sizeof(IMAGE_IMPORT_DESCRIPTOR);

    size_t thunk_bytes =(PACKER_BOOTSTRAP_API_COUNT + 1u) * sizeof(uint32_t);

    if (!range_fits(imports->descriptors_offset,descriptor_bytes,payload->size) ||
        !range_fits(imports->lookup_offset,thunk_bytes,payload->size) ||
        !range_fits(imports->iat_offset,thunk_bytes,payload->size) ||
        !range_fits(imports->dll_name_offset,sizeof("KERNEL32.dll"),payload->size)) {
        fprintf(stderr, "Invalid bootstrap import table range\n");
        return EXIT_FAILURE;
    }

    uint32_t thunks[PACKER_BOOTSTRAP_API_COUNT + 1u] = {0};

    for (size_t i = 0; i < PACKER_BOOTSTRAP_API_COUNT; ++i) {
        size_t item_size =sizeof(uint16_t) + strlen(bootstrap_api_names[i]) + 1u;

        if (!range_fits(imports->hint_name_offsets[i],item_size,payload->size)) {
            fprintf(stderr, "Invalid import name range\n");
            return EXIT_FAILURE;
        }

        uint64_t name_rva = (uint64_t)section_rva + imports->hint_name_offsets[i];

        if (name_rva >= (uint64_t)IMAGE_ORDINAL_FLAG32) {
            fprintf(stderr, "Import name RVA exceeds supported range\n");
            return EXIT_FAILURE;
        }

        thunks[i] = (uint32_t)name_rva;
    }

    IMAGE_IMPORT_DESCRIPTOR descriptors[2] = {0};

    descriptors[0].OriginalFirstThunk = section_rva + imports->lookup_offset;

    descriptors[0].Name = section_rva + imports->dll_name_offset;

    descriptors[0].FirstThunk = section_rva + imports->iat_offset;

    memcpy(payload->data + imports->descriptors_offset,descriptors,sizeof(descriptors));

    memcpy(payload->data + imports->lookup_offset,thunks,sizeof(thunks));

    memcpy(payload->data + imports->iat_offset,thunks,sizeof(thunks));

    uint32_t iat_rva = section_rva + imports->iat_offset;

    header->virtual_protect_iat  = iat_rva;
    header->load_library_iat     = iat_rva + 4u;
    header->get_proc_address_iat = iat_rva + 8u;
    header->flush_cache_iat      = iat_rva + 12u;
    header->exit_process_iat     = iat_rva + 16u;

    return EXIT_SUCCESS;
}

int packer_check_target_features(const PE32_Info *info)
{
    if (info == NULL) {
        fprintf(stderr, "Invalid target information\n");
        return EXIT_FAILURE;
    }

    /* 本函数的前提：info 来自成功的 pe_parse32() */
    WORD characteristics = info->file_header.Characteristics;

    if ((characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) == 0 ||
        (characteristics & IMAGE_FILE_DLL) != 0 ||
        (characteristics & IMAGE_FILE_SYSTEM) != 0) {
        fprintf(stderr, "Only ordinary executable images are supported\n");
        return EXIT_FAILURE;
    }

    /* 第一版使用固定基址目标 */
    if ((info->optional_header.DllCharacteristics &
         IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0) {
        fprintf(stderr, "ASLR-enabled targets are not supported yet\n");
        return EXIT_FAILURE;
    }

    DWORD directory_count =
        info->optional_header.NumberOfRvaAndSizes;

    if (directory_count > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
        fprintf(stderr, "Unsupported data directory count\n");
        return EXIT_FAILURE;
    }

    static const struct {
        unsigned int index;
        const char *name;
    } unsupported[] = {
        { IMAGE_DIRECTORY_ENTRY_BASERELOC,    "base relocations" },
        { IMAGE_DIRECTORY_ENTRY_TLS,          "TLS" },
        { IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR, ".NET" },
        { IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,  "load configuration" },
        { IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, "delay imports" },
        { IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT, "bound imports" }
    };

    for (size_t i = 0;
         i < sizeof(unsupported) / sizeof(unsupported[0]);
         ++i) {
        unsigned int index = unsupported[i].index;

        if (index >= directory_count) {
            continue;
        }

        IMAGE_DATA_DIRECTORY directory =
            info->optional_header.DataDirectory[index];

        if (directory.VirtualAddress != 0 || directory.Size != 0) {
            fprintf(
                stderr,
                "Unsupported target feature: %s\n",
                unsupported[i].name
            );
            return EXIT_FAILURE;
        }
    }

    return EXIT_SUCCESS;
}

int packer_check_section_layout(
    const PE_File *file,
    const PE32_Info *info
){
    if (file == NULL || info == NULL || file->data == NULL) {
        fprintf(stderr, "Invalid section layout arguments\n");
        return EXIT_FAILURE;
    }

    size_t count = info->file_header.NumberOfSections;

    /* 最多 95 个原节，为新节保留一个位置 */
    if (count == 0 || count >= PACKER_MAX_SECTIONS) {
        goto invalid_layout;
    }

    uint32_t fa = info->optional_header.FileAlignment;
    uint32_t sa = info->optional_header.SectionAlignment;
    uint32_t headers = info->optional_header.SizeOfHeaders;
    uint32_t image_size = info->optional_header.SizeOfImage;
    uint32_t entry = info->optional_header.AddressOfEntryPoint;

    if (fa < 0x200 || fa > 0x10000 ||
        (fa & (fa - 1u)) != 0 ||
        sa < 0x1000 || sa < fa ||
        (sa & (sa - 1u)) != 0) {
        goto invalid_layout;
    }

    if (headers == 0 || headers > file->size ||
        headers > image_size ||
        headers % fa != 0 || image_size % sa != 0) {
        goto invalid_layout;
    }

    /* 整个节表必须位于 SizeOfHeaders 范围内 */
    if (!range_fits(
            info->section_table_offset,
            count * sizeof(IMAGE_SECTION_HEADER),
            headers)) {
        goto invalid_layout;
    }

    uint32_t first_section_rva = 0;

    if (!align_up_u32(headers, sa, &first_section_rva)) {
        goto invalid_layout;
    }

    IMAGE_SECTION_HEADER sections[PACKER_MAX_SECTIONS] = {0};
    int entry_found = 0;

    for (size_t i = 0; i < count; ++i) {
        IMAGE_SECTION_HEADER *section = &sections[i];

        size_t offset = info->section_table_offset
                      + i * sizeof(*section);

        memcpy(section, file->data + offset, sizeof(*section));

        uint64_t span = section->Misc.VirtualSize;
        if (span < section->SizeOfRawData) {
            span = section->SizeOfRawData;
        }

        uint64_t begin = section->VirtualAddress;
        uint64_t end = begin + span;

        if (span != 0 &&
            (begin < first_section_rva ||
             section->VirtualAddress % sa != 0 ||
             end > image_size)) {
            goto invalid_layout;
        }

        uint64_t raw_begin = section->PointerToRawData;
        uint64_t raw_end = raw_begin + section->SizeOfRawData;

        if (section->SizeOfRawData != 0 &&
            (raw_begin < headers ||
             section->PointerToRawData % fa != 0 ||
             section->SizeOfRawData % fa != 0 ||
             !range_fits(
                 section->PointerToRawData,
                 section->SizeOfRawData,
                 file->size))) {
            goto invalid_layout;
        }

        /* 与已经读取的节比较 */
        for (size_t j = 0; j < i; ++j) {
            const IMAGE_SECTION_HEADER *previous = &sections[j];

            uint64_t previous_span = previous->Misc.VirtualSize;
            if (previous_span < previous->SizeOfRawData) {
                previous_span = previous->SizeOfRawData;
            }

            uint64_t previous_begin = previous->VirtualAddress;
            uint64_t previous_end = previous_begin + previous_span;

            if (span != 0 && previous_span != 0 &&
                begin < previous_end && previous_begin < end) {
                goto invalid_layout;
            }

            uint64_t previous_raw_begin = previous->PointerToRawData;
            uint64_t previous_raw_end =
                previous_raw_begin + previous->SizeOfRawData;

            if (section->SizeOfRawData != 0 &&
                previous->SizeOfRawData != 0 &&
                raw_begin < previous_raw_end &&
                previous_raw_begin < raw_end) {
                goto invalid_layout;
            }
        }

        /* 第一版要求入口位于有原始数据的可执行节内 */
        uint64_t entry_end = begin + section->SizeOfRawData;

        if ((section->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 &&
            section->SizeOfRawData != 0 &&
            entry >= begin && entry < entry_end) {
            entry_found = 1;
        }
    }

    if (!entry_found) {
        goto invalid_layout;
    }

    return EXIT_SUCCESS;

invalid_layout:
    fprintf(stderr, "Unsupported or overlapping section layout\n");
    return EXIT_FAILURE;
}