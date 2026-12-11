#ifndef ILP_PACKER_H
#define ILP_PACKER_H

#include "PE_Reader.h"
#include <stdint.h>

typedef struct {
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t rva;
    uint32_t image_size;
    size_t output_size;
} Packer_Layout;

int packer_check_header_space(
    const PE_File *file,
    const PE32_Info *info,
    size_t *new_header_offset
);

int packer_plan_section(
    const PE_File *file,
    const PE32_Info *info,
    size_t payload_size,
    Packer_Layout *layout
);

int packer_add_section(
    const PE_File *file,
    const PE32_Info *info,
    const unsigned char *payload,
    size_t payload_size,
    PE_File *output
);

// 添加stub到文件
int packer_add_stub(
    const PE_File *file,
    const PE32_Info *info,
    const PE_File *stub,
    PE_File *output
);

#endif