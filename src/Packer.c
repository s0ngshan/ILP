#include "Packer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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