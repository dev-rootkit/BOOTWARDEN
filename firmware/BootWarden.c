#include <Uefi.h>

static EFI_STATUS
WriteNumber(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out, CHAR16 *label, UINTN value)
{
    CHAR16 digits[23];
    UINTN index = 20;
    EFI_STATUS status = out->OutputString(out, label);
    if (status != EFI_SUCCESS) {
        return status;
    }
    digits[20] = L'\r';
    digits[21] = L'\n';
    digits[22] = 0;
    do {
        digits[--index] = (CHAR16)(L'0' + value % 10);
        value /= 10;
    } while (value != 0);
    return out->OutputString(out, &digits[index]);
}

EFI_STATUS EFIAPI
UefiMain(EFI_HANDLE image, EFI_SYSTEM_TABLE *system)
{
    (void)image;
    if (system == NULL || system->Hdr.Signature != EFI_SYSTEM_TABLE_SIGNATURE ||
        system->ConOut == NULL || system->ConOut->OutputString == NULL) {
        return EFI_UNSUPPORTED;
    }

    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *out = system->ConOut;
    CHAR16 vendor[49];
    UINTN i = 0;
    while (system->FirmwareVendor != NULL && i < 48 && system->FirmwareVendor[i] != 0) {
        CHAR16 ch = system->FirmwareVendor[i];
        vendor[i++] = (ch >= 32 && ch <= 126) ? ch : L'?';
    }
    vendor[i] = 0;

    if (out->OutputString(out, L"\r\nBW-PRE X64\r\nVendor: ") != EFI_SUCCESS ||
        out->OutputString(out, i ? vendor : L"UNKNOWN") != EFI_SUCCESS ||
        out->OutputString(out, L"\r\n") != EFI_SUCCESS ||
        WriteNumber(out, L"UEFI major: ", system->Hdr.Revision >> 16) != EFI_SUCCESS ||
        WriteNumber(out, L"UEFI minor: ", system->Hdr.Revision & 0xffff) != EFI_SUCCESS ||
        WriteNumber(out, L"Firmware revision: ", system->FirmwareRevision) != EFI_SUCCESS ||
        WriteNumber(out, L"Configuration tables: ", system->NumberOfTableEntries) != EFI_SUCCESS) {
        return EFI_DEVICE_ERROR;
    }
    return out->OutputString(out, L"BW-PRE END\r\n");
}
