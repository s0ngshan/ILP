#ifndef ILP_PACKER_H
#define ILP_PACKER_H

#include "PE_Reader.h"

int packer_check_header_space(
    const PE_File *file,
    const PE32_Info *info,
    size_t *new_header_offset
);

#endif