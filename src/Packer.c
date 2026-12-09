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
    if (payload_size == 0){
        fprintf(stderr,"Payload must be empty\n");
        return EXIT_FAILURE;
    }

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
        fprintf(stderr,"SizeOfImage exceeds PE23 limits\n");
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

int packer_add_section(
    const PE_File *file,
    const PE32_Info *info,
    const unsigned char *payload,
    size_t payload_size,
    PE_File *output
){
    
}