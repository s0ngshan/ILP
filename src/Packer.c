#include "Packer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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