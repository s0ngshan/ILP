#ifndef ILP_PACKER_H
#define ILP_PACKER_H

#include "PE_Reader.h"
#include "PackerFormat.h"
#include <stdint.h>

#define PACKER_MAX_SECTIONS 96u
#define PACKER_BOOTSTRAP_API_COUNT 5u

typedef struct {
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t rva;
    uint32_t image_size;
    size_t output_size;
} Packer_Layout;

typedef struct {
    ILP_Section_Record record;
    PE_File compressed;
} Packer_Compressed_Section;

typedef struct {
    Packer_Compressed_Section items[PACKER_MAX_SECTIONS];
    size_t count;
} Packer_Compressed_Set;

typedef struct {
    uint32_t descriptors_offset;
    uint32_t lookup_offset;
    uint32_t iat_offset;
    uint32_t dll_name_offset;

    uint32_t hint_name_offsets[PACKER_BOOTSTRAP_API_COUNT];

    uint32_t end_offset;
} Packer_Import_Layout;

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

int packer_prepare_section(
    const PE_File *file,
    const PE32_Info *info,
    Packer_Compressed_Set *output
);

void packer_free_section(Packer_Compressed_Set *set);

int packer_build_payload(
    const PE32_Info *info,
    const PE_File *stub,
    const Packer_Compressed_Set *sections,
    PE_File *output,
    Packer_Import_Layout *imports
);

int packer_plan_bootstrap_imports(
    size_t start_offset,
    Packer_Import_Layout *layout
);

int packer_write_bootstrap_imports(
    PE_File *payload,
    const Packer_Import_Layout *imports,
    uint32_t section_rva,
    ILP_Pack_Header *header
);

int packer_check_target_features(const PE32_Info *info);

int packer_check_section_layout(
    const PE_File *file,
    const PE32_Info *info
);

#endif