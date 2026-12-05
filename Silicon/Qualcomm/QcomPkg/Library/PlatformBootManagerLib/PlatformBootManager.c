#include <Protocol/EFIClock.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/DeviceBootManagerLib.h>
#include <Library/RfsProtectionLib.h>
#include <Library/ArmGicLib.h>
#include <Library/BaseLib.h>
#include <Library/IoLib.h>
#include <Library/PcdLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/AslUpdateLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Protocol/EFISmem.h>
#include <Library/BaseMemoryLib.h>
#include <Library/HobLib.h>
#include <Library/ArmSmmuDetachLib.h>
#include <Library/MemoryMapHelperLib.h>

// q2q 2026-11-17: the read-only GIC/SOCINFO/CMDDB diagnostics are always published as UEFI variables; their 10
// console lines (Print -> ConOut, drawn over the boot logo) are shown only in DEBUG builds.
#ifdef MDEPKG_NDEBUG
#define Q2Q_BDS_CONSOLE_DIAG  0
#else
#define Q2Q_BDS_CONSOLE_DIAG  1
#endif

STATIC
__attribute__((noinline))
UINT64
Q2qWifiTranslate (UINTN Address, UINT32 *Level)
{
  UINT64 Current, Saved, Result = MAX_UINT64;
  DEBUG ((DEBUG_ERROR, "Q2qWifi AT begin address=%lx\n", (UINT64)Address));
  __asm__ __volatile__ ("mrs %0, CurrentEL" : "=r" (Current));
  *Level = (UINT32)(Current >> 2);
  if (*Level != 1 && *Level != 2) {
    return Result;
  }
  __asm__ __volatile__ ("mrs %0, par_el1" : "=r" (Saved));
  if (*Level == 1) {
    __asm__ __volatile__ ("at s1e1r, %0" :: "r" (Address) : "memory");
  } else {
    __asm__ __volatile__ ("at s1e2r, %0" :: "r" (Address) : "memory");
  }
  __asm__ __volatile__ ("isb\n\tmrs %0, par_el1" : "=r" (Result) :: "memory");
  __asm__ __volatile__ ("msr par_el1, %0\n\tisb" :: "r" (Saved) : "memory");
  DEBUG ((DEBUG_ERROR, "Q2qWifi AT end address=%lx EL=%u PAR=%lx\n", (UINT64)Address, *Level, Result));
  return Result;
}


STATIC
BOOLEAN
Q2qTouchPowerAllowed (UINT8 IoConfig, UINT8 AnalogConfig, UINT8 Enable)
{
  return ((1500000U + (IoConfig & 31U) * 25000U) == 1800000U) &&
         ((2700000U + (AnalogConfig & 63U) * 25000U) == 3000000U) &&
         ((Enable & 0x19U) == 0x19U);
}

STATIC
VOID
Q2qPublishTouchPowerDiagnostic (VOID)
{
  typedef INT32 (EFIAPI *NATIVE_READ)(UINT32, UINT32, UINT32, UINT8 *);
  typedef INT32 (EFIAPI *NATIVE_WRITE)(UINT32, UINT32, UINT32, UINT32);
  typedef struct { UINT64 Revision; VOID *Methods[7]; } NATIVE_PROTOCOL;
  EFI_GUID ProtocolGuid = {0xea1269e6, 0x498a, 0xe8d0, {0xa8, 0x35, 0xbd, 0x6f, 0xbb, 0xf8, 0x41, 0x39}};
  EFI_GUID DataGuid = {0x6ef51788, 0x4962, 0x49a4, {0xa7, 0x03, 0xc2, 0x94, 0xc3, 0xf1, 0x73, 0x6e}};
  struct {
    UINT32 Magic, Version;
    UINT64 LocateStatus;
    UINT32 Flags;
    INT32 ReadEnable, ReadIo, ReadAnalog, ReadIdentity, WriteEnable, ReadBack;
    UINT32 IoMicrovolts, AnalogMicrovolts;
    UINT8 Before, After, IoConfig, AnalogConfig, Identity, Reserved[3];
    UINT32 Trial;
  } Data = {0x50543251, 1, 0, 0, -2, -2, -2, -2, -2, -2, 0, 0, 0, 0, 0, 0, 0, {0}, 1};
  CONST UINTN Methods[] = {0x1438, 0x1450, 0x1468, 0x1480, 0x1498, 0x14b0, 0x14c8};
  CONST UINT64 ReadCode[] = {0xf9000bfba9ba7bfdULL, 0xa90267fa910003fdULL};
  CONST UINT64 WriteCode[] = {0xa90157f6a9bd7bfdULL, 0xa9024ff4910003fdULL};
  CONST UINT64 GetCode[] = {0xf9000bf3a9be7bfdULL, 0xaa0303f3910003fdULL};
  NATIVE_PROTOCOL *Protocol = NULL;
  NATIVE_READ Read;
  NATIVE_WRITE Write;
  UINTN Base, Index, Pe, Descriptor;
  UINT64 Channel;
  UINT16 Channels;
  UINT8 Wanted;
  EFI_STATUS Status;

  if (AsciiStrCmp ((CONST CHAR8 *)PcdGetPtr (PcdSmbiosSystemRetailModel), "q2q") != 0) {
    return;
  }
  Status = gBS->LocateProtocol (&ProtocolGuid, NULL, (VOID **)&Protocol);
  Data.LocateStatus = (UINT64)Status;
  if (EFI_ERROR (Status) || Protocol == NULL) {
    goto Publish;
  }
  Data.Flags |= 1U;
  Data.Reserved[0] = 1;
  if (Protocol->Revision != 1 || (UINTN)Protocol < 0x90b8) {
    goto Publish;
  }
  Base = (UINTN)Protocol - 0x90b8;
  for (Index = 0; Index < ARRAY_SIZE (Methods); Index++) {
    Data.Reserved[0] = (UINT8)(2 + Index);
    if ((UINTN)Protocol->Methods[Index] != Base + Methods[Index]) {
      goto Publish;
    }
  }
  Data.Reserved[0] = 9;
  if (ReadUnaligned16 ((CONST UINT16 *)Base) != 0x5a4d) {
    goto Publish;
  }
  Pe = ReadUnaligned32 ((CONST UINT32 *)(Base + 0x3c));
  Data.Reserved[0] = 10;
  Data.Reserved[1] = (UINT8)Pe;
  Data.Reserved[2] = (UINT8)(Pe >> 8);
  if (Pe != 0xe58) {
    goto Publish;
  }
  Data.Reserved[0] = 11;
  if (ReadUnaligned32 ((CONST UINT32 *)(Base + Pe)) != 0x00004550) {
    goto Publish;
  }
  Data.Reserved[0] = 12;
  if (ReadUnaligned16 ((CONST UINT16 *)(Base + Pe + 4)) != 0xaa64) {
    goto Publish;
  }
  Data.Reserved[0] = 13;
  if (ReadUnaligned32 ((CONST UINT32 *)(Base + Pe + 80)) < 0x9700 ||
      ReadUnaligned32 ((CONST UINT32 *)(Base + Pe + 80)) > 0x20000) {
    goto Publish;
  }
  Data.Reserved[0] = 14;
  if (CompareMem ((CONST VOID *)(Base + 0x14c8), GetCode, sizeof (GetCode))) {
    goto Publish;
  }
  Data.Reserved[0] = 15;
  if (CompareMem ((CONST VOID *)(Base + 0x5dc4), ReadCode, sizeof (ReadCode))) {
    goto Publish;
  }
  Data.Reserved[0] = 16;
  if (CompareMem ((CONST VOID *)(Base + 0x5acc), WriteCode, sizeof (WriteCode))) {
    goto Publish;
  }
  Data.Reserved[0] = 0;
  Data.Flags |= 2U;
  Channel = ReadUnaligned64 ((CONST UINT64 *)(Base + 0x9450));
  Channels = ReadUnaligned16 ((CONST UINT16 *)(Base + 0x96a0));
  Data.Reserved[0] = 17;
  if (!Channels || Channels > 14) {
    goto Publish;
  }
  Data.Reserved[0] = 18;
  if (Channel >= Channels) {
    goto Publish;
  }
  Data.Reserved[0] = 19;
  if (!(*(CONST UINT8 *)(Base + 0x969e) & 1U)) {
    goto Publish;
  }
  Descriptor = Base + 0x9480 + (UINTN)Channel * 36;
  Data.Reserved[0] = 20;
  if (CompareMem ((CONST VOID *)Descriptor, "s2dos05_i2c_a", sizeof ("s2dos05_i2c_a"))) {
    goto Publish;
  }
  Data.Reserved[0] = 21;
  if (ReadUnaligned32 ((CONST UINT32 *)(Descriptor + 16)) != 77) {
    goto Publish;
  }
  Data.Reserved[0] = 22;
  if (ReadUnaligned32 ((CONST UINT32 *)(Descriptor + 20)) != 76) {
    goto Publish;
  }
  Data.Reserved[0] = 0;
  Data.Flags |= 4U;
  Read = (NATIVE_READ)(Base + 0x5dc4);
  Write = (NATIVE_WRITE)(Base + 0x5acc);
  {
    struct {
      UINT32 Magic, Flags;
      INT32 Results[5];
      UINT8 Values[5], Reserved[3];
    } Wifi = {0x46573251, 7, {-2, -2, -2, -2, -2}, {0}, {0}};
    CONST UINT32 Registers[] = {0, 0x0b, 0x0c, 0x0d, 0x0e};
    for (Index = 0; Index < ARRAY_SIZE (Registers); Index++) {
      Wifi.Results[Index] = Read ((UINT32)Channel, 0xb2, Registers[Index], &Wifi.Values[Index]);
    }
    gRT->SetVariable (L"Q2qWifiPowerDiag", &DataGuid,
      EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
      sizeof (Wifi), &Wifi);
  }
  {
    struct {
      UINT32 Magic, Flags;
      INT32 WriteResults[4], ReadResults[4];
      UINT8 Before[4], After[4], Reserved[4];
    } Rail = {0x52573251, 0, {-2, -2, -2, -2}, {-2, -2, -2, -2}, {0}, {0}, {0}};
    CONST UINT32 Registers[] = {0x0c, 0x0e, 0x0b, 0x0d};
    CONST UINT8 Targets[] = {0x62, 0x98, 0xd8, 0xd8};
    UINT8 Id = 0xff;
    INT32 Initial[5];
    Initial[0] = Read ((UINT32)Channel, 0xb2, 0, &Id);
    for (Index = 0; Index < ARRAY_SIZE (Registers); Index++) {
      Initial[Index + 1] = Read ((UINT32)Channel, 0xb2, Registers[Index], &Rail.Before[Index]);
    }
    if (!Initial[0] && !Initial[1] && !Initial[2] && !Initial[3] && !Initial[4]) {
      Rail.Flags |= 1U;
      if (Id == 0 && (Rail.Before[0] == 0xc0 || Rail.Before[0] == 0x62) &&
          (Rail.Before[1] == 0x40 || Rail.Before[1] == 0x98) &&
          (Rail.Before[2] == 0x18 || Rail.Before[2] == 0x58 || Rail.Before[2] == 0xd8) &&
          (Rail.Before[3] == 0x18 || Rail.Before[3] == 0x58 || Rail.Before[3] == 0xd8)) {
        Rail.Flags |= 2U;
        for (Index = 0; Index < ARRAY_SIZE (Registers); Index++) {
          Rail.WriteResults[Index] = Rail.Before[Index] == Targets[Index] ? 0 :
            Write ((UINT32)Channel, 0xb2, Registers[Index], Targets[Index]);
          if (Rail.WriteResults[Index]) {
            break;
          }
          Rail.ReadResults[Index] = Read ((UINT32)Channel, 0xb2, Registers[Index], &Rail.After[Index]);
          if (Rail.ReadResults[Index] || Rail.After[Index] != Targets[Index]) {
            break;
          }
        }
        if (Index == ARRAY_SIZE (Registers)) {
          Rail.Flags |= 4U;
          gBS->Stall (100);
        }
      }
    }
    gRT->SetVariable (L"Q2qWifiRailDiag", &DataGuid,
      EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
      sizeof (Rail), &Rail);
  }
  {
    struct {
      UINT32 Magic, Version;
      EFI_STATUS LocateStatus;
      UINT64 ProtocolVersion;
      EFI_STATUS GcdStatus;
      UINT64 GcdBase, GcdLength;
      UINT32 GcdType, Count;
      struct {
        EFI_STATUS LookupStatus, EnabledStatus, OnStatus;
        UINTN Id;
        UINT32 Hertz;
        BOOLEAN Enabled, On;
        UINT8 Reserved[2];
        EFI_STATUS FrequencyStatus;
      } Clocks[8];
    } Diag;
    EFI_GUID ClockGuid = EFI_CLOCK_PROTOCOL_GUID;
    EFI_CLOCK_PROTOCOL *Clock = NULL;
    EFI_GCD_MEMORY_SPACE_DESCRIPTOR Gcc;
    STATIC_ASSERT (sizeof (Diag) == 440, "Wi-Fi clock report ABI mismatch");
    CONST CHAR8 *Names[] = {"gcc_pcie_0_pipe_clk", "gcc_pcie_0_aux_clk",
      "gcc_pcie_0_cfg_ahb_clk", "gcc_pcie_0_mstr_axi_clk", "gcc_pcie_0_slv_axi_clk",
      "gcc_pcie_0_slv_q2a_axi_clk", "gcc_aggre_noc_pcie_0_axi_clk", "gcc_aggre_noc_pcie_tbu_clk"};
    ZeroMem (&Diag, sizeof (Diag));
    ZeroMem (&Gcc, sizeof (Gcc));
    Diag.Magic = 0x43573251;
    Diag.Version = 1;
    Diag.Count = ARRAY_SIZE (Names);
    Diag.GcdStatus = gDS->GetMemorySpaceDescriptor (0x100000, &Gcc);
    if (!EFI_ERROR (Diag.GcdStatus)) {
      Diag.GcdBase = Gcc.BaseAddress;
      Diag.GcdLength = Gcc.Length;
      Diag.GcdType = Gcc.GcdMemoryType;
    }
    Diag.LocateStatus = gBS->LocateProtocol (&ClockGuid, NULL, (VOID **)&Clock);
    if (!EFI_ERROR (Diag.LocateStatus) && Clock != NULL) {
      Diag.ProtocolVersion = Clock->Version;
    }
    for (Index = 0; Index < ARRAY_SIZE (Names); Index++) {
      Diag.Clocks[Index].LookupStatus = EFI_NOT_READY;
      Diag.Clocks[Index].EnabledStatus = EFI_NOT_READY;
      Diag.Clocks[Index].OnStatus = EFI_NOT_READY;
      Diag.Clocks[Index].FrequencyStatus = EFI_NOT_READY;
      if (!EFI_ERROR (Diag.LocateStatus) && Clock != NULL && Clock->Version == EFI_CLOCK_PROTOCOL_VERSION &&
          !EFI_ERROR (Diag.GcdStatus) && Gcc.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo &&
          Gcc.BaseAddress <= 0x100000 && Gcc.Length >= 0x1f0000 && Gcc.BaseAddress + Gcc.Length >= 0x2f0000 &&
          Clock->GetClockID != NULL && Clock->IsClockEnabled != NULL && Clock->IsClockOn != NULL && Clock->GetClockFreqHz != NULL) {
        Diag.Clocks[Index].LookupStatus = Clock->GetClockID (Clock, Names[Index], &Diag.Clocks[Index].Id);
        if (!EFI_ERROR (Diag.Clocks[Index].LookupStatus)) {
          Diag.Clocks[Index].EnabledStatus = Clock->IsClockEnabled (Clock, Diag.Clocks[Index].Id, &Diag.Clocks[Index].Enabled);
          Diag.Clocks[Index].OnStatus = Clock->IsClockOn (Clock, Diag.Clocks[Index].Id, &Diag.Clocks[Index].On);
          Diag.Clocks[Index].FrequencyStatus = Clock->GetClockFreqHz (Clock, Diag.Clocks[Index].Id, &Diag.Clocks[Index].Hertz);
        }
      }
    }
    {
      struct {
        UINT32 Magic, Version;
        EFI_STATUS DomainLookup, DomainEnable;
        UINTN DomainId;
        UINT32 Count, Reserved;
        struct {
          EFI_STATUS EnableStatus, EnabledStatus, OnStatus;
          UINTN Id;
          BOOLEAN BeforeEnabled, BeforeOn, AfterEnabled, AfterOn;
          UINT32 Reserved;
        } Clocks[7];
      } Vote;
      STATIC_ASSERT (sizeof (Vote) == 320, "Wi-Fi clock vote report ABI mismatch");
      ZeroMem (&Vote, sizeof (Vote));
      Vote.Magic = 0x56573251;
      Vote.Version = 1;
      Vote.Count = 7;
      Vote.DomainLookup = EFI_NOT_READY;
      Vote.DomainEnable = EFI_NOT_READY;
      for (Index = 0; Index < 7; Index++) {
        Vote.Clocks[Index].EnableStatus = EFI_NOT_READY;
        Vote.Clocks[Index].EnabledStatus = EFI_NOT_READY;
        Vote.Clocks[Index].OnStatus = EFI_NOT_READY;
        Vote.Clocks[Index].Id = Diag.Clocks[Index + 1].Id;
        Vote.Clocks[Index].BeforeEnabled = Diag.Clocks[Index + 1].Enabled;
        Vote.Clocks[Index].BeforeOn = Diag.Clocks[Index + 1].On;
      }
      if (!EFI_ERROR (Diag.LocateStatus) && Clock != NULL && Clock->Version == EFI_CLOCK_PROTOCOL_VERSION &&
          !EFI_ERROR (Diag.GcdStatus) && Gcc.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo &&
          Gcc.BaseAddress <= 0x100000 && Gcc.Length >= 0x1f0000 && Gcc.BaseAddress + Gcc.Length >= 0x2f0000 &&
          Clock->GetClockPowerDomainID != NULL && Clock->EnableClockPowerDomain != NULL && Clock->EnableClock != NULL) {
        BOOLEAN Ready = TRUE;
        for (Index = 0; Index < ARRAY_SIZE (Names); Index++) {
          Ready = Ready && !EFI_ERROR (Diag.Clocks[Index].LookupStatus) &&
            !EFI_ERROR (Diag.Clocks[Index].EnabledStatus) && !EFI_ERROR (Diag.Clocks[Index].OnStatus);
        }
        if (Ready) {
          Vote.DomainLookup = Clock->GetClockPowerDomainID (Clock, "gcc_pcie_0_gdsc", &Vote.DomainId);
          if (!EFI_ERROR (Vote.DomainLookup)) {
            Vote.DomainEnable = Clock->EnableClockPowerDomain (Clock, Vote.DomainId);
          }
          if (!EFI_ERROR (Vote.DomainEnable)) {
            for (Index = 0; Index < 7; Index++) {
              Vote.Clocks[Index].EnableStatus = Vote.Clocks[Index].BeforeEnabled ? EFI_SUCCESS :
                Clock->EnableClock (Clock, Vote.Clocks[Index].Id);
              if (EFI_ERROR (Vote.Clocks[Index].EnableStatus)) {
                break;
              }
              Vote.Clocks[Index].EnabledStatus = Clock->IsClockEnabled (Clock, Vote.Clocks[Index].Id, &Vote.Clocks[Index].AfterEnabled);
              Vote.Clocks[Index].OnStatus = Clock->IsClockOn (Clock, Vote.Clocks[Index].Id, &Vote.Clocks[Index].AfterOn);
              if (EFI_ERROR (Vote.Clocks[Index].EnabledStatus) || EFI_ERROR (Vote.Clocks[Index].OnStatus) ||
                  !Vote.Clocks[Index].AfterEnabled || !Vote.Clocks[Index].AfterOn) {
                break;
              }
            }
          }
        }
      }
      {
        struct {
          UINT32 Magic, Version, Flags, Count;
          UINT64 Addresses[8];
          UINT32 Values[8];
        } Reset;
        CONST UINTN Registers[] = {0x16b000, 0x16b004, 0x16c014, 0x16c020,
          0x16c01c, 0x16c028, 0x16f00c, 0x16f010};
        STATIC_ASSERT (sizeof (Reset) == 112, "Wi-Fi GCC snapshot ABI mismatch");
        ZeroMem (&Reset, sizeof (Reset));
        Reset.Magic = 0x52533251;
        Reset.Version = 1;
        Reset.Count = ARRAY_SIZE (Registers);
        BOOLEAN Ready = !EFI_ERROR (Vote.DomainLookup) && !EFI_ERROR (Vote.DomainEnable);
        for (Index = 0; Index < 7; Index++) {
          Ready = Ready && !EFI_ERROR (Vote.Clocks[Index].EnableStatus) &&
            !EFI_ERROR (Vote.Clocks[Index].EnabledStatus) && !EFI_ERROR (Vote.Clocks[Index].OnStatus) &&
            Vote.Clocks[Index].AfterEnabled && Vote.Clocks[Index].AfterOn;
        }
        for (Index = 0; Index < ARRAY_SIZE (Registers); Index++) {
          Reset.Addresses[Index] = Registers[Index];
        }
        if (Ready && !EFI_ERROR (Diag.GcdStatus) && Gcc.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo &&
            Gcc.BaseAddress <= 0x100000 && Gcc.Length >= 0x1f0000 && Gcc.BaseAddress + Gcc.Length >= 0x2f0000) {
          Reset.Flags |= 1U;
          for (Index = 0; Index < ARRAY_SIZE (Registers); Index++) {
            Reset.Values[Index] = MmioRead32 (Registers[Index]);
          }
          Reset.Flags |= 2U;
        }
        gRT->SetVariable (L"Q2qWifiGccDiag", &DataGuid,
          EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
          sizeof (Reset), &Reset);
      }
      {
        struct {
          UINT32 Magic, Version, Count, Flags;
          struct {
            UINT64 Base, Length;
            EFI_STATUS Descriptor, Add, Attributes;
            UINT32 BeforeType, Flags;
          } Regions[2];
        } Apply;
        CONST UINT64 Bases[] = {0x1c00000, 0x1c06000};
        CONST UINT64 Lengths[] = {0x3000, 0x2000};
        STATIC_ASSERT (sizeof (Apply) == 112, "Wi-Fi map application ABI mismatch");
        ZeroMem (&Apply, sizeof (Apply));
        Apply.Magic = 0x41573251;
        Apply.Version = 1;
        Apply.Count = 2;
        BOOLEAN Ready = !EFI_ERROR (Vote.DomainLookup) && !EFI_ERROR (Vote.DomainEnable) &&
          gDS->AddMemorySpace != NULL && gDS->SetMemorySpaceAttributes != NULL;
        for (Index = 0; Index < 7; Index++) {
          Ready = Ready && !EFI_ERROR (Vote.Clocks[Index].EnableStatus) &&
            !EFI_ERROR (Vote.Clocks[Index].EnabledStatus) && !EFI_ERROR (Vote.Clocks[Index].OnStatus) &&
            Vote.Clocks[Index].AfterEnabled && Vote.Clocks[Index].AfterOn;
        }
        for (Index = 0; Index < 2; Index++) {
          Apply.Regions[Index].Base = Bases[Index];
          Apply.Regions[Index].Length = Lengths[Index];
          Apply.Regions[Index].Descriptor = EFI_NOT_READY;
          Apply.Regions[Index].Add = EFI_NOT_READY;
          Apply.Regions[Index].Attributes = EFI_NOT_READY;
        }
        if (Ready) {
          for (Index = 0; Index < 2; Index++) {
            EFI_GCD_MEMORY_SPACE_DESCRIPTOR Region;
            ZeroMem (&Region, sizeof (Region));
            Apply.Regions[Index].Descriptor = gDS->GetMemorySpaceDescriptor (Bases[Index], &Region);
            if (EFI_ERROR (Apply.Regions[Index].Descriptor)) {
              break;
            }
            Apply.Regions[Index].BeforeType = Region.GcdMemoryType;
            if (Region.GcdMemoryType != EfiGcdMemoryTypeNonExistent ||
                Region.BaseAddress > Bases[Index] || Region.Length < Lengths[Index] ||
                Bases[Index] - Region.BaseAddress > Region.Length - Lengths[Index]) {
              break;
            }
            Apply.Regions[Index].Flags |= 1U;
            Apply.Regions[Index].Add = gDS->AddMemorySpace (
              EfiGcdMemoryTypeMemoryMappedIo, Bases[Index], Lengths[Index], EFI_MEMORY_UC | EFI_MEMORY_XP);
            if (EFI_ERROR (Apply.Regions[Index].Add)) {
              break;
            }
            Apply.Regions[Index].Flags |= 2U;
            Apply.Regions[Index].Attributes = gDS->SetMemorySpaceAttributes (
              Bases[Index], Lengths[Index], EFI_MEMORY_UC | EFI_MEMORY_XP);
            if (EFI_ERROR (Apply.Regions[Index].Attributes)) {
              break;
            }
            Apply.Regions[Index].Flags |= 4U;
          }
        }
        Apply.Flags = Apply.Regions[0].Flags == 7 && Apply.Regions[1].Flags == 7;
        gRT->SetVariable (L"Q2qWifiMapApply", &DataGuid,
          EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Apply), &Apply);
      }
      {
        struct {
          UINT32 Magic, Version, Level, Count;
          struct {
            UINT64 Address, Par;
            EFI_STATUS GcdStatus;
            UINT64 GcdBase, GcdLength;
            UINT32 GcdType, Flags;
          } Regions[8];
        } Mapping;
        CONST UINTN Addresses[] = {0x16b004, 0x1c00040, 0x1c001b0, 0x1c06214,
          0x1c06240, 0x1c06200, 0x1c06244, 0x60000000};
        STATIC_ASSERT (sizeof (Mapping) == 400, "Wi-Fi translation report ABI mismatch");
        ZeroMem (&Mapping, sizeof (Mapping));
        Mapping.Magic = 0x4d573251;
        Mapping.Version = 1;
        Mapping.Count = ARRAY_SIZE (Addresses);
        for (Index = 0; Index < ARRAY_SIZE (Addresses); Index++) {
          EFI_GCD_MEMORY_SPACE_DESCRIPTOR Region;
          ZeroMem (&Region, sizeof (Region));
          Mapping.Regions[Index].Address = Addresses[Index];
          Mapping.Regions[Index].Par = Q2qWifiTranslate (Addresses[Index], &Mapping.Level);
          if (Mapping.Level == 1 || Mapping.Level == 2) {
            Mapping.Regions[Index].Flags |= 1U;
          }
          Mapping.Regions[Index].GcdStatus = gDS->GetMemorySpaceDescriptor (Addresses[Index], &Region);
          DEBUG ((DEBUG_ERROR, "Q2qWifi GCD end address=%lx status=%r\n", (UINT64)Addresses[Index], Mapping.Regions[Index].GcdStatus));
          if (!EFI_ERROR (Mapping.Regions[Index].GcdStatus)) {
            Mapping.Regions[Index].GcdBase = Region.BaseAddress;
            Mapping.Regions[Index].GcdLength = Region.Length;
            Mapping.Regions[Index].GcdType = Region.GcdMemoryType;
            if (Region.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo &&
                Region.BaseAddress <= Addresses[Index] && Region.Length >= 4 &&
                Addresses[Index] - Region.BaseAddress <= Region.Length - 4) {
              Mapping.Regions[Index].Flags |= 2U;
            }
          }
        }
        gRT->SetVariable (L"Q2qWifiMappingDiag", &DataGuid,
          EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
          sizeof (Mapping), &Mapping);
        {
          struct {
            UINT32 Magic, Version, Count, Flags;
            UINT64 Addresses[6];
            UINT32 Values[6];
          } Regs;
          STATIC_ASSERT (sizeof (Regs) == 88, "Wi-Fi PCIe register snapshot ABI mismatch");
          BOOLEAN Ready = !EFI_ERROR (Vote.DomainLookup) && !EFI_ERROR (Vote.DomainEnable);
          ZeroMem (&Regs, sizeof (Regs));
          Regs.Magic = 0x50573251;
          Regs.Version = 1;
          Regs.Count = 6;
          for (Index = 0; Index < 7; Index++) {
            Ready = Ready && !EFI_ERROR (Vote.Clocks[Index].EnableStatus) &&
              !EFI_ERROR (Vote.Clocks[Index].EnabledStatus) && !EFI_ERROR (Vote.Clocks[Index].OnStatus) &&
              Vote.Clocks[Index].AfterEnabled && Vote.Clocks[Index].AfterOn;
          }
          for (Index = 0; Index < 6; Index++) {
            Regs.Addresses[Index] = Addresses[Index + 1];
            Ready = Ready && Mapping.Regions[Index + 1].Flags == 3 &&
              Mapping.Regions[Index + 1].Par == ((Addresses[Index + 1] & ~0xfffULL) | 0xb00);
          }
          if (Ready) {
            Regs.Flags |= 1U;
            for (Index = 0; Index < 6; Index++) {
              Regs.Values[Index] = MmioRead32 (Addresses[Index + 1]);
            }
            Regs.Flags |= 2U;
          }
          gRT->SetVariable (L"Q2qWifiPcieRegs", &DataGuid,
            EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Regs), &Regs);
          {
            struct {
              UINT32 Magic, Version, Stage, Flags;
              UINT32 GpioBefore[8], GpioAfter[8];
              EFI_STATUS Status[8];
              UINT32 RchngHz, PipeMuxBefore, PipeMuxAfter, PhyPolls, PhyStatus, LtssmPolls, LtssmFinal, ClockOn;
              UINT32 Parf[6];
              UINT32 LtssmTrace[8];
            } Up;
            CONST UINT32 Pins[] = {64, 94, 95, 96};
            CONST UINT32 ParfOffsets[] = {0x0, 0x40, 0x174, 0x1a8, 0x1000, 0x1b0};
            CONST UINT32 PhySequence[] = {0x240, 0x3, 0x94, 0x8, 0x154, 0x34, 0x16c, 0x8, 0x58, 0xf, 0xa4, 0x42, 0x110, 0x24, 0x11c, 0x3, 0x118, 0xb4, 0x10c, 0x2, 0x1bc, 0x11, 0xbc, 0x82, 0xd4, 0x3, 0xd0, 0x55, 0xcc, 0x55, 0xb0, 0x1a, 0xac, 0xa, 0xc4, 0x68, 0xe0, 0x2, 0xdc, 0xaa, 0xd8, 0xab, 0xb8, 0x34, 0xb4, 0x14, 0x158, 0x1, 0x74, 0x6, 0x7c, 0x16, 0x84, 0x36, 0x78, 0x6, 0x80, 0x16, 0x88, 0x36, 0x1b0, 0x1e, 0x1ac, 0xca, 0x1b8, 0x18, 0x1b4, 0xa2, 0x50, 0x7, 0x10, 0x1, 0x1c, 0x31, 0x20, 0x1, 0x24, 0xde, 0x28, 0x7, 0x30, 0x4c, 0x34, 0x6, 0xee4, 0x20, 0xe84, 0x75, 0xe90, 0x3f, 0x115c, 0x7f, 0x1160, 0xff, 0x1164, 0xbf, 0x1168, 0x3f, 0x116c, 0xd8, 0x1170, 0xdc, 0x1174, 0xdc, 0x1178, 0x5c, 0x117c, 0x34, 0x1180, 0xa6, 0x1190, 0x34, 0x10d8, 0x7, 0xe3c, 0x1d, 0xe40, 0xc, 0x10dc, 0x0, 0x104c, 0x8, 0x1050, 0x8, 0x1044, 0xf0, 0x11a4, 0x38, 0x10cc, 0xf0, 0x694, 0x0, 0x654, 0x0, 0x6a8, 0xf, 0x48, 0x90, 0x620, 0xc1, 0x388, 0x77, 0x398, 0xb, 0x2dc, 0x5, 0x338, 0x9, 0x200, 0x0, 0x244, 0x3};
            CONST CHAR8 *UpNames[] = {"gcc_pcie_0_clkref_en", "gcc_pcie0_phy_rchng_clk", "gcc_pcie_0_pipe_clk"};
            UINTN UpIds[3] = {0, 0, 0};
            UINTN Step;
            UINT32 Value = 0;
            BOOLEAN On = FALSE;
            STATIC_ASSERT (sizeof (Up) == 232, "Wi-Fi PCIe bring-up report ABI mismatch");
            ZeroMem (&Up, sizeof (Up));
            Up.Magic = 0x42573251;
            Up.Version = 1;
            for (Step = 0; Step < 8; Step++) {
              Up.Status[Step] = EFI_NOT_READY;
            }
            for (Step = 0; Step < 4; Step++) {
              Up.GpioBefore[Step * 2] = MmioRead32 (0x0f100000 + Pins[Step] * 0x1000);
              Up.GpioBefore[Step * 2 + 1] = MmioRead32 (0x0f100000 + Pins[Step] * 0x1000 + 4);
            }
            if (Regs.Flags == 3 && Regs.Values[1] == 0 && Regs.Values[4] == 1 && Regs.Values[5] == 0 &&
                Clock->SetClockFreqHz != NULL && Clock->IsClockOn != NULL) {
              Up.Stage = 1;
              MmioWrite32 (0x0f100000 + 64 * 0x1000 + 4, 2);
              MmioWrite32 (0x0f100000 + 64 * 0x1000, 0x3c3);
              MmioWrite32 (0x0f100000 + 94 * 0x1000 + 4, 0);
              MmioWrite32 (0x0f100000 + 94 * 0x1000, 0x201);
              gBS->Stall (100000);
              Up.Stage = 2;
              for (Step = 0; Step < 2; Step++) {
                Up.Status[Step * 2] = Clock->GetClockID (Clock, UpNames[Step], &UpIds[Step]);
                if (EFI_ERROR (Up.Status[Step * 2])) {
                  break;
                }
                if (Step == 1) {
                  Up.Status[7] = Clock->SetClockFreqHz (Clock, UpIds[Step], 100000000, EFI_CLOCK_FREQUENCY_HZ_AT_LEAST, &Up.RchngHz);
                }
                Up.Status[Step * 2 + 1] = Clock->EnableClock (Clock, UpIds[Step]);
                if (EFI_ERROR (Up.Status[Step * 2 + 1]) || EFI_ERROR (Clock->IsClockOn (Clock, UpIds[Step], &On)) || !On) {
                  break;
                }
                Up.ClockOn |= 1U << Step;
              }
              if (Up.ClockOn == 3) {
                Up.Stage = 3;
                MmioWrite32 (0x16b000, 1);
                gBS->Stall (1000);
                MmioWrite32 (0x16b000, 0);
                MmioWrite32 (0x16c01c, 1);
                gBS->Stall (1000);
                MmioWrite32 (0x16c01c, 0);
                gBS->Stall (1000);
                Up.Stage = 4;
                for (Step = 0; Step < 6; Step++) {
                  Up.Parf[Step] = MmioRead32 (0x1c00000 + ParfOffsets[Step]);
                }
                MmioWrite32 (0x1c00000 + 0x1000, 4);
                MmioAnd32 (0x1c00000 + 0x40, ~1U);
                MmioWrite32 (0x1c00000 + 0x168, 0);
                MmioAnd32 (0x1c00000 + 0x0, ~BIT29);
                MmioOr32 (0x1c00000 + 0x174, BIT4);
                MmioOr32 (0x1c00000 + 0x1a8, BIT31);
                Up.Stage = 5;
                for (Step = 0; Step < ARRAY_SIZE (PhySequence); Step += 2) {
                  MmioWrite32 (0x1c06000 + PhySequence[Step], PhySequence[Step + 1]);
                }
                Up.Stage = 6;
                Up.Status[4] = Clock->GetClockID (Clock, UpNames[2], &UpIds[2]);
                if (!EFI_ERROR (Up.Status[4])) {
                  Up.Status[5] = Clock->EnableClock (Clock, UpIds[2]);
                }
                for (Up.PhyPolls = 0; Up.PhyPolls < 400; Up.PhyPolls++) {
                  Up.PhyStatus = MmioRead32 (0x1c06214);
                  if (!(Up.PhyStatus & BIT6)) {
                    break;
                  }
                  gBS->Stall (50);
                }
                if (!EFI_ERROR (Up.Status[4]) && !EFI_ERROR (Clock->IsClockOn (Clock, UpIds[2], &On)) && On) {
                  Up.ClockOn |= 4U;
                }
                Up.PipeMuxBefore = MmioRead32 (0x16b054);
                if (!(Up.PhyStatus & BIT6)) {
                  Up.Stage = 7;
                  if ((Up.PipeMuxBefore & 3) == 2) {
                    MmioWrite32 (0x16b054, Up.PipeMuxBefore & ~3U);
                  }
                  Up.PipeMuxAfter = MmioRead32 (0x16b054);
                  gBS->Stall (1000);
                  MmioWrite32 (0x0f100000 + 94 * 0x1000 + 4, 2);
                  gBS->Stall (1000);
                  Up.Stage = 8;
                  MmioOr32 (0x1c00000 + 0x1b0, BIT8);
                  for (Up.LtssmPolls = 0; Up.LtssmPolls < 2000; Up.LtssmPolls++) {
                    Value = MmioRead32 (0x1c00000 + 0x1b0);
                    if (Up.Flags < 8 && (Up.Flags == 0 || Up.LtssmTrace[Up.Flags - 1] != (Value & 0x3f))) {
                      Up.LtssmTrace[Up.Flags++] = Value & 0x3f;
                    }
                    if ((Value & 0x3f) == 0x11) {
                      break;
                    }
                    gBS->Stall (100);
                  }
                  Up.LtssmFinal = Value;
                  if ((Value & 0x3f) == 0x11) {
                    Up.Stage = 9;
                  }
                }
              }
            }
            for (Step = 0; Step < 4; Step++) {
              Up.GpioAfter[Step * 2] = MmioRead32 (0x0f100000 + Pins[Step] * 0x1000);
              Up.GpioAfter[Step * 2 + 1] = MmioRead32 (0x0f100000 + Pins[Step] * 0x1000 + 4);
            }
            gRT->SetVariable (L"Q2qWifiPcieBringup", &DataGuid,
              EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Up), &Up);
            {
              struct {
                UINT32 Magic, Version, Stage, Flags;
                EFI_STATUS Status[4];
                UINT32 Rp[6], RpLink;
                UINT32 ParfBefore[4], ParfAfter[4];
                UINT32 Atu[8];
                UINT32 Block[10];
                UINT32 Probe[6];
                UINT32 Reserved;
              } Ecam;
              CONST UINT8 Mcfg[] = {0x4d, 0x43, 0x46, 0x47, 0x3c, 0x00, 0x00, 0x00, 0x01, 0x9b, 0x51, 0x43, 0x4f, 0x4d, 0x20, 0x20, 0x51, 0x43, 0x4f, 0x4d, 0x45, 0x44, 0x4b, 0x32, 0x50, 0x83, 0x00, 0x00, 0x51, 0x43, 0x4f, 0x4d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
              CONST UINT32 EcamParf[] = {0x350, 0x358, 0x0, 0x1b0};
              CONST UINT32 AtuOffsets[] = {0x0, 0x4, 0x8, 0xc, 0x10, 0x14, 0x18, 0x20};
              CONST UINT32 BlockValues[] = {0x60001000, 0, 0x600fffff, 0, 0x60001000, 0, 0x600fffff, 0, 0x60000000, 0};
              EFI_GUID AcpiTableGuid = EFI_ACPI_TABLE_PROTOCOL_GUID;
              EFI_ACPI_TABLE_PROTOCOL *AcpiTable = NULL;
              EFI_GCD_MEMORY_SPACE_DESCRIPTOR Window;
              UINTN TableKey = 0;
              UINTN Item;
              STATIC_ASSERT (sizeof (Ecam) == 208, "Wi-Fi PCIe ECAM report ABI mismatch");
              STATIC_ASSERT (sizeof (Mcfg) == 60, "Audited MCFG size mismatch");
              ZeroMem (&Ecam, sizeof (Ecam));
              ZeroMem (&Window, sizeof (Window));
              Ecam.Magic = 0x45573251;
              Ecam.Version = 1;
              for (Item = 0; Item < 4; Item++) {
                Ecam.Status[Item] = EFI_NOT_READY;
              }
              if (Up.Stage == 9) {
                for (Item = 0; Item < 4; Item++) {
                  Ecam.ParfBefore[Item] = MmioRead32 (0x1c00000 + EcamParf[Item]);
                }
              }
              if (Up.Stage == 9 && (Ecam.ParfBefore[3] & 0x13f) == 0x111) {
                Ecam.Stage = 1;
                Ecam.Status[0] = gDS->GetMemorySpaceDescriptor (0x60000000, &Window);
                if (!EFI_ERROR (Ecam.Status[0]) && Window.GcdMemoryType == EfiGcdMemoryTypeNonExistent &&
                    Window.BaseAddress <= 0x60000000 && Window.Length >= 0x200000 &&
                    0x60000000 - Window.BaseAddress <= Window.Length - 0x200000) {
                  Ecam.Status[1] = gDS->AddMemorySpace (EfiGcdMemoryTypeMemoryMappedIo, 0x60000000, 0x200000, EFI_MEMORY_UC | EFI_MEMORY_XP);
                  if (!EFI_ERROR (Ecam.Status[1])) {
                    Ecam.Status[2] = gDS->SetMemorySpaceAttributes (0x60000000, 0x200000, EFI_MEMORY_UC | EFI_MEMORY_XP);
                  }
                }
                if (!EFI_ERROR (Ecam.Status[0]) && !EFI_ERROR (Ecam.Status[1]) && !EFI_ERROR (Ecam.Status[2])) {
                  Ecam.Stage = 2;
                  Ecam.Rp[0] = MmioRead32 (0x60000000);
                  Ecam.Rp[1] = MmioRead32 (0x60000004);
                  Ecam.Rp[2] = MmioRead32 (0x60000008);
                  Ecam.Rp[3] = MmioRead32 (0x6000000c);
                  Ecam.Rp[4] = MmioRead32 (0x60000018);
                  Ecam.RpLink = MmioRead32 (0x60000080);
                  if ((Ecam.Rp[0] & 0xffff) == 0x17cb && ((Ecam.Rp[3] >> 16) & 0x7f) == 1 && (Ecam.Rp[2] >> 16) != 0x0604) {
                    Ecam.Reserved = Ecam.Rp[2];
                    MmioOr32 (0x600008bc, BIT0);
                    MmioWrite32 (0x60000008, (Ecam.Rp[2] & 0xffffU) | 0x06040000U);
                    MmioAnd32 (0x600008bc, ~BIT0);
                    Ecam.Rp[2] = MmioRead32 (0x60000008);
                  }
                  if ((Ecam.Rp[0] & 0xffff) == 0x17cb && (Ecam.Rp[2] >> 16) == 0x0604 && ((Ecam.Rp[3] >> 16) & 0x7f) == 1) {
                    Ecam.Stage = 3;
                    MmioWrite32 (0x1c00000 + 0x358, 0x4000000);
                    MmioWrite32 (0x60000018, (Ecam.Rp[4] & 0xff000000U) | 0x00010100U);
                    Ecam.Rp[5] = MmioRead32 (0x60000018);
                    MmioWrite32 (0x60001004, 0);
                    MmioWrite32 (0x60001000, 4);
                    MmioWrite32 (0x60001008, 0x60100000);
                    MmioWrite32 (0x6000100c, 0);
                    MmioWrite32 (0x60001010, 0x601fffff);
                    MmioWrite32 (0x60001014, 0x00100000);
                    MmioWrite32 (0x60001018, 0);
                    MmioWrite32 (0x60001020, 0);
                    MmioWrite32 (0x60001004, BIT31 | BIT28);
                    for (Item = 0; Item < 8; Item++) {
                      Ecam.Atu[Item] = MmioRead32 (0x60001000 + AtuOffsets[Item]);
                    }
                    if ((Ecam.Rp[5] & 0xffffff) == 0x010100 && (Ecam.Atu[0] & 0x1f) == 4 &&
                        (Ecam.Atu[1] & (BIT31 | BIT28)) == (BIT31 | BIT28) && Ecam.Atu[2] == 0x60100000 &&
                        Ecam.Atu[3] == 0 && Ecam.Atu[4] == 0x601fffff && Ecam.Atu[5] == 0x00100000 && Ecam.Atu[6] == 0) {
                      Ecam.Stage = 4;
                      for (Item = 0; Item < 10; Item++) {
                        MmioWrite32 (0x1c00360 + Item * 4, BlockValues[Item]);
                      }
                      for (Item = 0; Item < 10; Item++) {
                        Ecam.Block[Item] = MmioRead32 (0x1c00360 + Item * 4);
                      }
                      if (CompareMem (Ecam.Block, BlockValues, sizeof (BlockValues)) == 0) {
                        Ecam.Stage = 5;
                        MmioOr32 (0x1c00000, BIT26);
                        if (MmioRead32 (0x1c00000) & BIT26) {
                          Ecam.Stage = 6;
                          Ecam.Probe[0] = MmioRead32 (0x60008000);
                          for (Item = 0; Item < 1000; Item++) {
                            Ecam.Probe[1] = MmioRead32 (0x60100000);
                            if (Ecam.Probe[1] != 0xffffffff) {
                              break;
                            }
                            gBS->Stall (1000);
                          }
                          Ecam.Flags = (UINT32)Item << 8;
                          if (Ecam.Probe[0] == 0xffffffff && (Ecam.Probe[1] & 0xffff) == 0x17cb) {
                            Ecam.Stage = 7;
                            Ecam.Probe[2] = MmioRead32 (0x60100004);
                            Ecam.Probe[3] = MmioRead32 (0x60100008);
                            Ecam.Probe[4] = MmioRead32 (0x6010000c);
                            Ecam.Probe[5] = MmioRead32 (0x60100010);
                            Ecam.Status[3] = gBS->LocateProtocol (&AcpiTableGuid, NULL, (VOID **)&AcpiTable);
                            if (!EFI_ERROR (Ecam.Status[3])) {
                              Ecam.Status[3] = AcpiTable->InstallAcpiTable (AcpiTable, (VOID *)Mcfg, sizeof (Mcfg), &TableKey);
                              if (!EFI_ERROR (Ecam.Status[3])) {
                                Ecam.Stage = 8;
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
              if (Up.Stage == 9) {
                for (Item = 0; Item < 4; Item++) {
                  Ecam.ParfAfter[Item] = MmioRead32 (0x1c00000 + EcamParf[Item]);
                }
              }
              Ecam.Flags |= Ecam.Stage == 8;
              gRT->SetVariable (L"Q2qWifiPcieEcam", &DataGuid,
                EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Ecam), &Ecam);
              {
                struct {
                  UINT32 Magic, Version, Stage, Flags;
                  EFI_STATUS Install, Uninstall;
                  UINT32 SidCfgBefore, SidCfgAfter, Entry0, EntryHash, NonZero, Reserved;
                } Iort;
                CONST UINT8 IortTable[] = {0x49, 0x4f, 0x52, 0x54, 0x34, 0x04, 0x00, 0x00, 0x00, 0xd2, 0x51, 0x43, 0x4f, 0x4d, 0x20, 0x20, 0x51, 0x43, 0x4f, 0x4d, 0x45, 0x44, 0x4b, 0x32, 0x50, 0x83, 0x00, 0x00, 0x51, 0x43, 0x4f, 0x4d, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcc, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x4c, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x4c, 0x03, 0x00, 0x00, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x81, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x83, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x86, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x87, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x88, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x89, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8e, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x91, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x92, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x93, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x94, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x96, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd5, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd6, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd9, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xda, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xdb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xdc, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xdd, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xde, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xdf, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5b, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5d, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5e, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5f, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x60, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x61, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x62, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x63, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x65, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x66, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x67, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x68, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x69, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6a, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6b, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6d, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6e, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6f, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x70, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x71, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x72, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x73, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x74, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x75, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x76, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x77, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x79, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xab, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xac, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xad, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xae, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xaf, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb0, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb1, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb2, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb3, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb4, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb5, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb6, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb7, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb9, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc2, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xbc, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc5, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xe2, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc7, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc8, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc9, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd1, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd2, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd3, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd4, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd5, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd6, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd7, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd8, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x66, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x69, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x7f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x81, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x83, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x86, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xca, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x87, 0x01, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
                UINTN IortKey = 0;
                STATIC_ASSERT (sizeof (Iort) == 56, "Wi-Fi PCIe IORT report ABI mismatch");
                STATIC_ASSERT (sizeof (IortTable) == 1076, "Audited reduced IORT size mismatch");
                ZeroMem (&Iort, sizeof (Iort));
                Iort.Magic = 0x49573251;
                Iort.Version = 1;
                Iort.Install = EFI_NOT_READY;
                Iort.Uninstall = EFI_NOT_READY;
                if (Ecam.Stage == 8) {
                  Iort.Stage = 1;
                  Iort.SidCfgBefore = MmioRead32 (0x1c02c00);
                  for (Item = 0; Item < 256; Item++) {
                    MmioWrite32 (0x1c02000 + Item * 4, 0);
                  }
                  MmioWrite32 (0x1c02000 + 0x15 * 4, 0x01000100);
                  MmioAnd32 (0x1c02c00, ~BIT0);
                  Iort.SidCfgAfter = MmioRead32 (0x1c02c00);
                  Iort.Entry0 = MmioRead32 (0x1c02000);
                  Iort.EntryHash = MmioRead32 (0x1c02000 + 0x15 * 4);
                  for (Item = 0; Item < 256; Item++) {
                    if (Item != 0x15 && MmioRead32 (0x1c02000 + Item * 4) != 0) {
                      Iort.NonZero++;
                    }
                  }
                  if (!(Iort.SidCfgAfter & BIT0) && Iort.Entry0 == 0 && Iort.EntryHash == 0x01000100 && Iort.NonZero == 0) {
                    Iort.Stage = 2;
                    Iort.Install = AcpiTable->InstallAcpiTable (AcpiTable, (VOID *)IortTable, sizeof (IortTable), &IortKey);
                    if (!EFI_ERROR (Iort.Install)) {
                      Iort.Stage = 3;
                    }
                  }
                  if (Iort.Stage != 3) {
                    Iort.Uninstall = AcpiTable->UninstallAcpiTable (AcpiTable, TableKey);
                  }
                }
                Iort.Flags = Iort.Stage == 3;
                gRT->SetVariable (L"Q2qWifiPcieIort", &DataGuid,
                  EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Iort), &Iort);
                {
                  struct {
                    UINT32 Magic, Version, Stage, Flags;
                    UINT32 Scr0, Idr0, Idr1, Gfsr;
                    UINT32 NumSmr, Valid, MatchIndex, FreeIndex;
                    UINT32 NumCb, BypassCb, CbUsers, CbarBefore;
                    UINT32 SctlrBefore, CbarAfter, SctlrAfter, S2crAfter;
                    UINT32 SmrAfter, SmrMaskAfter, MatchSmr, MatchS2cr;
                    UINT32 GfsrAfter, ValidMap[3];
                    UINT32 FirstValidSmr, FirstValidS2cr, Attempt, HighestFree;
                    struct {
                      UINT64 Lookup, Enable;
                      UINT32 Before, After;
                    } Tbu[2];
                    UINT32 VoteBefore, VoteAfter, Direct, Reserved;
                  } Smmu;
                  CONST CHAR8 *TbuNames[] = {"gcc_ddrss_pcie_sf_tbu_clk", "gcc_aggre_noc_pcie_1_axi_clk"};
                  UINTN  TbuId;
                  UINTN  TbuStep;
                  BOOLEAN TbuState;
                  UINT32 SmrValue;
                  UINT32 S2crValue;
                  UINTN  CbBase;
                  STATIC_ASSERT (sizeof (Smmu) == 192, "Wi-Fi PCIe SMMU/TBU report ABI mismatch");
                  ZeroMem (&Smmu, sizeof (Smmu));
                  Smmu.Magic = 0x53573251;
                  Smmu.Version = 5;
                  Smmu.MatchIndex = MAX_UINT32;
                  Smmu.FreeIndex = MAX_UINT32;
                  Smmu.HighestFree = MAX_UINT32;
                  Smmu.BypassCb = MAX_UINT32;
                  CbBase = 0;
                  if (Iort.Stage == 3) {
                    Smmu.Stage = 1;
                    Smmu.VoteBefore = MmioRead32 (0x152000);
                    for (TbuStep = 0; TbuStep < 2; TbuStep++) {
                      Smmu.Tbu[TbuStep].Lookup = EFI_NOT_READY;
                      Smmu.Tbu[TbuStep].Enable = EFI_NOT_READY;
                      if (Clock != NULL && Clock->GetClockID != NULL && Clock->EnableClock != NULL && Clock->IsClockEnabled != NULL && Clock->IsClockOn != NULL) {
                        Smmu.Tbu[TbuStep].Lookup = Clock->GetClockID (Clock, TbuNames[TbuStep], &TbuId);
                        if (!EFI_ERROR (Smmu.Tbu[TbuStep].Lookup)) {
                          if (!EFI_ERROR (Clock->IsClockEnabled (Clock, TbuId, &TbuState)) && TbuState) {
                            Smmu.Tbu[TbuStep].Before |= 1;
                          }
                          if (!EFI_ERROR (Clock->IsClockOn (Clock, TbuId, &TbuState)) && TbuState) {
                            Smmu.Tbu[TbuStep].Before |= 2;
                          }
                          Smmu.Tbu[TbuStep].Enable = (Smmu.Tbu[TbuStep].Before & 1) ? EFI_SUCCESS : Clock->EnableClock (Clock, TbuId);
                          if (!EFI_ERROR (Clock->IsClockEnabled (Clock, TbuId, &TbuState)) && TbuState) {
                            Smmu.Tbu[TbuStep].After |= 1;
                          }
                          if (!EFI_ERROR (Clock->IsClockOn (Clock, TbuId, &TbuState)) && TbuState) {
                            Smmu.Tbu[TbuStep].After |= 2;
                          }
                        }
                      }
                    }
                    if (EFI_ERROR (Smmu.Tbu[0].Lookup) && (Smmu.VoteBefore & BIT19) == 0) {
                      Smmu.Direct = 1;
                      MmioOr32 (0x152000, BIT19);
                    }
                    Smmu.VoteAfter = MmioRead32 (0x152000);
                    Smmu.Scr0 = MmioRead32 (0x15000000);
                    Smmu.Idr0 = MmioRead32 (0x15000020);
                    Smmu.Idr1 = MmioRead32 (0x15000024);
                    Smmu.Gfsr = MmioRead32 (0x15000048);
                    Smmu.NumSmr = Smmu.Idr0 & 0xff;
                    Smmu.NumCb = Smmu.Idr1 & 0xff;
                    if ((Smmu.Idr0 & BIT27) && Smmu.NumSmr != 0 && Smmu.NumSmr <= 96 && Smmu.NumCb != 0 && (Smmu.Idr1 & BIT31) == 0) {
                      Smmu.BypassCb = Smmu.NumCb - 1;
                      CbBase = 0x15000000 + ((UINTN)1 << (((Smmu.Idr1 >> 28) & 7) + 13)) + (UINTN)Smmu.BypassCb * 0x1000;
                    }
                    if (CbBase != 0 && CbBase + 0x1000 <= 0x15100000) {
                      Smmu.Stage = 2;
                      Smmu.CbarBefore = MmioRead32 (0x15001000 + Smmu.BypassCb * 4);
                      Smmu.SctlrBefore = MmioRead32 (CbBase);
                      for (Item = 0; Item < Smmu.NumSmr; Item++) {
                        SmrValue = MmioRead32 (0x15000800 + Item * 4);
                        if (SmrValue & BIT31) {
                          S2crValue = MmioRead32 (0x15000c00 + Item * 4);
                          if (Smmu.Valid == 0) {
                            Smmu.FirstValidSmr = SmrValue;
                            Smmu.FirstValidS2cr = S2crValue;
                          }
                          Smmu.Valid++;
                          Smmu.ValidMap[Item / 32] |= 1U << (Item % 32);
                          if ((S2crValue & 0x30000) == 0 && (S2crValue & 0xff) == Smmu.BypassCb) {
                            Smmu.CbUsers++;
                          }
                          if (Smmu.MatchIndex == MAX_UINT32 && ((SmrValue ^ 0x1c01) & ~(SmrValue >> 16) & 0x7fff) == 0) {
                            Smmu.MatchIndex = (UINT32)Item;
                            Smmu.MatchSmr = SmrValue;
                            Smmu.MatchS2cr = S2crValue;
                          }
                        } else {
                          if (Smmu.FreeIndex == MAX_UINT32) {
                            Smmu.FreeIndex = (UINT32)Item;
                          }
                          Smmu.HighestFree = (UINT32)Item;
                        }
                      }
                      if (Smmu.MatchIndex == MAX_UINT32 && Smmu.FreeIndex != MAX_UINT32 && Smmu.CbUsers == 0 && (Smmu.SctlrBefore & BIT0) == 0) {
                        Smmu.Stage = 3;
                        MmioWrite32 (CbBase, 0x0a5f0000);
                        MmioWrite32 (0x15001000 + Smmu.BypassCb * 4, 0x00010000);
                        MmioWrite32 (0x15000c00 + Smmu.FreeIndex * 4, Smmu.BypassCb);
                        Smmu.Attempt = 1;
                        MmioWrite32 (0x15000800 + Smmu.FreeIndex * 4, BIT31 | 0x1c01);
                        Smmu.SmrAfter = MmioRead32 (0x15000800 + Smmu.FreeIndex * 4);
                        if (Smmu.SmrAfter != (BIT31 | 0x1c01)) {
                          Smmu.Attempt = 2;
                          MmioWrite32 (0x15000800 + Smmu.FreeIndex * 4, BIT31 | 0x00011c00);
                          Smmu.SmrMaskAfter = MmioRead32 (0x15000800 + Smmu.FreeIndex * 4);
                        }
                        Smmu.SctlrAfter = MmioRead32 (CbBase);
                        Smmu.CbarAfter = MmioRead32 (0x15001000 + Smmu.BypassCb * 4);
                        Smmu.S2crAfter = MmioRead32 (0x15000c00 + Smmu.FreeIndex * 4);
                        Smmu.GfsrAfter = MmioRead32 (0x15000048);
                        if (Smmu.SctlrAfter == 0x0a5f0000 && ((Smmu.CbarAfter >> 16) & 3) == 1 && (Smmu.S2crAfter & 0x300ff) == Smmu.BypassCb && (Smmu.SmrAfter == (BIT31 | 0x1c01) || Smmu.SmrMaskAfter == (BIT31 | 0x00011c00))) {
                          Smmu.Stage = 4;
                        }
                      }
                    }
                  }
                  Smmu.Flags = Smmu.Stage == 4;
                  gRT->SetVariable (L"Q2qWifiSmmu", &DataGuid,
                    EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Smmu), &Smmu);
                }
              }
            }
          }
        }
      }
      gRT->SetVariable (L"Q2qWifiClockVote", &DataGuid,
        EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
        sizeof (Vote), &Vote);
    }
    gRT->SetVariable (L"Q2qWifiClockDiag", &DataGuid,
      EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
      sizeof (Diag), &Diag);
    {
      struct {
        UINT32 Magic, Version, Count, Reserved;
        UINT64 DomainLookup, DomainEnable, DomainId;
        UINT64 MdssDomainLookup, MdssDomainEnable, MdssDomainId;
        struct {
          UINT64 Lookup, Enable, EnabledStatus, OnStatus, Id;
          UINT8 BeforeEnabled, BeforeOn, AfterEnabled, AfterOn;
          UINT8 Reserved[4];
        } Clocks[17];
      } Gpu;
      CONST CHAR8 *Names[] = {"gcc_gpu_memnoc_gfx_clk", "gcc_gpu_snoc_dvm_gfx_clk",
        "gpu_cc_ahb_clk", "gpu_cc_cx_gmu_clk", "gpu_cc_hlos1_vote_gpu_smmu_clk",
        "gpu_cc_hub_aon_clk", "gpu_cc_hub_cx_int_clk", "gpu_cc_cxo_clk",
        "gcc_ddrss_gpu_axi_clk", "gcc_disp_ahb_clk", "gcc_disp_hf_axi_clk",
        "gcc_disp_sf_axi_clk", "disp_cc_mdss_ahb_clk", "disp_cc_mdss_mdp_clk",
        "disp_cc_mdss_vsync_clk", "disp_cc_mdss_mdp_lut_clk", "disp_cc_mdss_rot_clk"};
      UINTN Step;
      STATIC_ASSERT (sizeof (Gpu) == 880, "GPU clock vote report ABI mismatch");
      STATIC_ASSERT (ARRAY_SIZE (Names) == 17, "GPU clock name count mismatch");
      ZeroMem (&Gpu, sizeof (Gpu));
      Gpu.Magic = 0x47573251;
      Gpu.Version = 3;
      Gpu.Count = 17;
      Gpu.DomainLookup = EFI_NOT_READY;
      Gpu.DomainEnable = EFI_NOT_READY;
      Gpu.MdssDomainLookup = EFI_NOT_READY;
      Gpu.MdssDomainEnable = EFI_NOT_READY;
      for (Step = 0; Step < ARRAY_SIZE (Names); Step++) {
        Gpu.Clocks[Step].Lookup = EFI_NOT_READY;
        Gpu.Clocks[Step].Enable = EFI_NOT_READY;
        Gpu.Clocks[Step].EnabledStatus = EFI_NOT_READY;
        Gpu.Clocks[Step].OnStatus = EFI_NOT_READY;
      }
      if (!EFI_ERROR (Diag.LocateStatus) && Clock != NULL && Clock->Version == EFI_CLOCK_PROTOCOL_VERSION &&
          Clock->GetClockID != NULL && Clock->EnableClock != NULL && Clock->IsClockEnabled != NULL &&
          Clock->IsClockOn != NULL && Clock->GetClockPowerDomainID != NULL && Clock->EnableClockPowerDomain != NULL) {
        Gpu.DomainLookup = Clock->GetClockPowerDomainID (Clock, "gpu_cc_cx_gdsc", &Gpu.DomainId);
        if (!EFI_ERROR (Gpu.DomainLookup)) {
          Gpu.DomainEnable = Clock->EnableClockPowerDomain (Clock, Gpu.DomainId);
        }
        for (Step = 0; Step < ARRAY_SIZE (Names); Step++) {
          BOOLEAN Enabled = FALSE;
          BOOLEAN On = FALSE;
          if (Step == 12) {
            Gpu.MdssDomainLookup = Clock->GetClockPowerDomainID (Clock, "disp_cc_mdss_core_gdsc", &Gpu.MdssDomainId);
            if (!EFI_ERROR (Gpu.MdssDomainLookup)) {
              Gpu.MdssDomainEnable = Clock->EnableClockPowerDomain (Clock, Gpu.MdssDomainId);
            }
          }
          Gpu.Clocks[Step].Lookup = Clock->GetClockID (Clock, Names[Step], &Gpu.Clocks[Step].Id);
          if (EFI_ERROR (Gpu.Clocks[Step].Lookup)) {
            continue;
          }
          if (!EFI_ERROR (Clock->IsClockEnabled (Clock, Gpu.Clocks[Step].Id, &Enabled))) {
            Gpu.Clocks[Step].BeforeEnabled = Enabled ? 1 : 0;
          }
          if (!EFI_ERROR (Clock->IsClockOn (Clock, Gpu.Clocks[Step].Id, &On))) {
            Gpu.Clocks[Step].BeforeOn = On ? 1 : 0;
          }
          Gpu.Clocks[Step].Enable = Enabled ? EFI_SUCCESS : Clock->EnableClock (Clock, Gpu.Clocks[Step].Id);
          Enabled = FALSE;
          On = FALSE;
          Gpu.Clocks[Step].EnabledStatus = Clock->IsClockEnabled (Clock, Gpu.Clocks[Step].Id, &Enabled);
          Gpu.Clocks[Step].OnStatus = Clock->IsClockOn (Clock, Gpu.Clocks[Step].Id, &On);
          if (!EFI_ERROR (Gpu.Clocks[Step].EnabledStatus)) {
            Gpu.Clocks[Step].AfterEnabled = Enabled ? 1 : 0;
          }
          if (!EFI_ERROR (Gpu.Clocks[Step].OnStatus)) {
            Gpu.Clocks[Step].AfterOn = On ? 1 : 0;
          }
        }
      }
      gRT->SetVariable (L"Q2qGpuClk", &DataGuid,
        EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
        sizeof (Gpu), &Gpu);
      {
        EFI_GUID DetachGuid = {0x591ba1ea, 0xc314, 0x5e53, {0xb4, 0x5f, 0x3b, 0xf3, 0x15, 0x68, 0x50, 0x02}};
        VOID *Hob = GetFirstGuidHob (&DetachGuid);
        if (Hob != NULL && GET_GUID_HOB_DATA_SIZE (Hob) == sizeof (Q2Q_SMMU_DETACH_DIAGNOSTIC)) {
          gRT->SetVariable (L"Q2qSmmuDetachV1", &DataGuid,
            EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
            GET_GUID_HOB_DATA_SIZE (Hob), GET_GUID_HOB_DATA (Hob));
        }
      }
      {
        EFI_GUID BankGuid = {0x28cb9557, 0x76cb, 0x52eb, {0x93, 0x08, 0x68, 0xdc, 0x47, 0x4a, 0x6a, 0x53}};
        VOID *Hob = GetFirstGuidHob (&BankGuid);
        if (Hob != NULL && GET_GUID_HOB_DATA_SIZE (Hob) == sizeof (Q2Q_SMMU_BANK_DIAGNOSTIC)) {
          gRT->SetVariable (L"Q2qSmmuBanksV1", &DataGuid,
            EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
            GET_GUID_HOB_DATA_SIZE (Hob), GET_GUID_HOB_DATA (Hob));
        }
      }
      {
        struct {
          UINT32 Magic, Version, Stage, Flags;
          EFI_STATUS Lookup, OnStatus, EnabledStatus;
          UINT32 ClockId, On, Enabled, Scr0, Idr0, Idr1, Gfsr, NumSmr, NumCb, Count;
          struct {
            UINT32 Index, Smr, S2cr, Cb, ReadFlags, Cbar, Sctlr, Tcr, Fsr, Reserved;
            UINT64 Ttbr0, Ttbr1;
          } Rows[8];
        } MdpSmmu;
        BOOLEAN On = FALSE;
        BOOLEAN Enabled = FALSE;
        UINTN ClockId = 0;
        UINTN Index;
        STATIC_ASSERT (sizeof (MdpSmmu) == 528, "MDP SMMU read-only report ABI mismatch");
        ZeroMem (&MdpSmmu, sizeof (MdpSmmu));
        MdpSmmu.Magic = 0x4d533251;
        MdpSmmu.Version = 2;
        MdpSmmu.Lookup = EFI_NOT_READY;
        MdpSmmu.OnStatus = EFI_NOT_READY;
        MdpSmmu.EnabledStatus = EFI_NOT_READY;
        if (!EFI_ERROR (Diag.LocateStatus) && Clock != NULL && Clock->Version == EFI_CLOCK_PROTOCOL_VERSION &&
            Clock->GetClockID != NULL && Clock->IsClockOn != NULL && Clock->IsClockEnabled != NULL && Clock->EnableClock != NULL) {
          MdpSmmu.Lookup = Clock->GetClockID (Clock, "gcc_hlos1_vote_mmu_tcu_clk", &ClockId);
          if (!EFI_ERROR (MdpSmmu.Lookup) && ClockId <= MAX_UINT32) {
            MdpSmmu.ClockId = (UINT32)ClockId;
            MdpSmmu.Flags |= BIT1;
            MdpSmmu.Lookup = Clock->EnableClock (Clock, ClockId);
            MdpSmmu.OnStatus = Clock->IsClockOn (Clock, ClockId, &On);
            MdpSmmu.EnabledStatus = Clock->IsClockEnabled (Clock, ClockId, &Enabled);
            MdpSmmu.On = On ? 1 : 0;
            MdpSmmu.Enabled = Enabled ? 1 : 0;
          } else if (!EFI_ERROR (MdpSmmu.Lookup)) {
            MdpSmmu.Lookup = EFI_BAD_BUFFER_SIZE;
          }
        }
        if (!EFI_ERROR (MdpSmmu.Lookup) && !EFI_ERROR (MdpSmmu.OnStatus) &&
            !EFI_ERROR (MdpSmmu.EnabledStatus) && On && Enabled) {
          MdpSmmu.Stage = 1;
          MdpSmmu.Scr0 = MmioRead32 (0x15000000);
          MdpSmmu.Idr0 = MmioRead32 (0x15000020);
          MdpSmmu.Idr1 = MmioRead32 (0x15000024);
          MdpSmmu.Gfsr = MmioRead32 (0x15000048);
          MdpSmmu.NumSmr = MdpSmmu.Idr0 & 0xff;
          MdpSmmu.NumCb = MdpSmmu.Idr1 & 0xff;
          if ((MdpSmmu.Idr0 & BIT27) && (MdpSmmu.Idr1 & BIT31) == 0 &&
              MdpSmmu.NumSmr != 0 && MdpSmmu.NumSmr <= 128 &&
              MdpSmmu.NumCb != 0 && MdpSmmu.NumCb <= 128) {
            MdpSmmu.Stage = 2;
            for (Index = 0; Index < MdpSmmu.NumSmr; Index++) {
              UINT32 Smr = MmioRead32 (0x15000800 + Index * 4);
              UINT32 Mask = (Smr >> 16) & 0x7fff;
              UINT32 Sid = Smr & 0x7fff;
              UINT32 S2cr;
              UINT32 Cb;
              UINTN CbBase;
              if (!(Smr & BIT31) || (((Sid ^ 0x820) & ~Mask) != 0 && ((Sid ^ 0x821) & ~Mask) != 0)) {
                continue;
              }
              if (MdpSmmu.Count == ARRAY_SIZE (MdpSmmu.Rows)) {
                MdpSmmu.Flags |= BIT0;
                continue;
              }
              S2cr = MmioRead32 (0x15000c00 + Index * 4);
              Cb = S2cr & 0xff;
              MdpSmmu.Rows[MdpSmmu.Count].Index = (UINT32)Index;
              MdpSmmu.Rows[MdpSmmu.Count].Smr = Smr;
              MdpSmmu.Rows[MdpSmmu.Count].S2cr = S2cr;
              MdpSmmu.Rows[MdpSmmu.Count].Cb = Cb;
              CbBase = 0x15000000 + ((UINTN)1 << (((MdpSmmu.Idr1 >> 28) & 7) + 13)) + (UINTN)Cb * 0x1000;
              if ((S2cr & 0x30000) == 0 && Cb < MdpSmmu.NumCb && CbBase + 0x60 <= 0x150d0000) {
                MdpSmmu.Rows[MdpSmmu.Count].Cbar = MmioRead32 (0x15001000 + Cb * 4);
                MdpSmmu.Rows[MdpSmmu.Count].Sctlr = MmioRead32 (CbBase);
                MdpSmmu.Rows[MdpSmmu.Count].Tcr = MmioRead32 (CbBase + 0x30);
                MdpSmmu.Rows[MdpSmmu.Count].Fsr = MmioRead32 (CbBase + 0x58);
                MdpSmmu.Rows[MdpSmmu.Count].Ttbr0 = MmioRead64 (CbBase + 0x20);
                MdpSmmu.Rows[MdpSmmu.Count].Ttbr1 = MmioRead64 (CbBase + 0x28);
                MdpSmmu.Rows[MdpSmmu.Count].ReadFlags = 1;
              }
              MdpSmmu.Count++;
            }
          }
        }
        gRT->SetVariable (L"Q2qMdpSmmuV1", &DataGuid,
          EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
          sizeof (MdpSmmu), &MdpSmmu);
      }
      {
        struct {
          UINT32 Magic, Version, Raw, Valid;
          UINT64 Address, Gate;
        } Mdp;
        STATIC_ASSERT (sizeof (Mdp) == 32, "MDP revision report ABI mismatch");
        ZeroMem (&Mdp, sizeof (Mdp));
        Mdp.Magic = 0x564d3251;
        Mdp.Version = 1;
        Mdp.Address = 0x0ae00000;
        // q2q live DT mdp_phys and Linux sde_kms_get_hw_version: offset 0.
        // Never access an unpowered display aperture.
        if (!EFI_ERROR (Gpu.MdssDomainLookup) && !EFI_ERROR (Gpu.MdssDomainEnable)) {
          Mdp.Gate |= BIT16;
        }
        for (Step = 9; Step < 17; Step++) {
          if (!EFI_ERROR (Gpu.Clocks[Step].Lookup) &&
              !EFI_ERROR (Gpu.Clocks[Step].Enable) &&
              !EFI_ERROR (Gpu.Clocks[Step].OnStatus) && Gpu.Clocks[Step].AfterOn) {
            Mdp.Gate |= 1U << (Step - 9);
          }
        }
        if (Mdp.Gate == (BIT16 | 0xff)) {
          Mdp.Raw = MmioRead32 ((UINTN)Mdp.Address);
          Mdp.Valid = 1;
        }
        gRT->SetVariable (L"Q2qMdpVersion", &DataGuid,
          EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
          sizeof (Mdp), &Mdp);
      }
    }
  }
  Data.ReadEnable = Read ((UINT32)Channel, 0xc0, 3, &Data.Before);
  Data.ReadIo = Read ((UINT32)Channel, 0xc0, 5, &Data.IoConfig);
  Data.ReadAnalog = Read ((UINT32)Channel, 0xc0, 6, &Data.AnalogConfig);
  Data.ReadIdentity = Read ((UINT32)Channel, 0xc0, 0x61, &Data.Identity);
  if (Data.ReadEnable || Data.ReadIo || Data.ReadAnalog || Data.ReadIdentity) {
    goto Publish;
  }
  Data.Flags |= 8U;
  Data.IoMicrovolts = 1500000U + (Data.IoConfig & 31U) * 25000U;
  Data.AnalogMicrovolts = 2700000U + (Data.AnalogConfig & 63U) * 25000U;
  if (!Q2qTouchPowerAllowed (Data.IoConfig, Data.AnalogConfig, Data.Before)) {
    goto Publish;
  }
  Data.Flags |= 16U;
  Wanted = (UINT8)(Data.Before | 6U);
  if (Wanted == Data.Before) {
    Data.After = Data.Before;
    Data.Flags |= 128U;
  } else {
    Data.Flags |= 32U;
    Data.WriteEnable = Write ((UINT32)Channel, 0xc0, 3, Wanted);
    if (Data.WriteEnable) {
      goto Publish;
    }
    Data.ReadBack = Read ((UINT32)Channel, 0xc0, 3, &Data.After);
    if (!Data.ReadBack && Data.After == Wanted) {
      Data.Flags |= 64U;
      gBS->Stall (20000);
    }
  }
Publish:
  Status = gRT->SetVariable (L"Q2qTouchPowerDiag", &DataGuid,
             EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
             sizeof (Data), &Data);
  DEBUG ((EFI_D_ERROR, "Q2Q TOUCH POWER: flags=%x enable=%02x/%02x IO=%u AVDD=%u variable=%r\n",
          Data.Flags, Data.Before, Data.After, Data.IoMicrovolts, Data.AnalogMicrovolts, Status));
}

STATIC
VOID
Q2qPublishGicDiagnostic (VOID)
{
  EFI_GUID Guid = {0xe6e1c119, 0x4d0a, 0x4b5c, {0x96, 0x9c, 0x42, 0x49, 0xde, 0x82, 0xfb, 0xfa}};
  struct {
    UINT32 Magic;
    UINT32 Version;
    UINT64 Distributor;
    UINT32 Typer;
    UINT32 MaxSpi;
    UINT32 MaxExtSpi;
    UINT32 IpccMask;
  } Data;
  CONST UINT32 Irqs[] = {0x105, 0x106, 0x107, 0x384};
  EFI_STATUS Status;
  UINTN Index;

  if ((AsciiStrCmp ((CONST CHAR8 *)PcdGetPtr (PcdSmbiosSystemRetailModel), "q2q") != 0) ||
      (PcdGet64 (PcdGicDistributorBase) != 0x17A00000)) {
    return;
  }
  Data.Magic = 0x44473251;
  Data.Version = 1;
  Data.Distributor = PcdGet64 (PcdGicDistributorBase);
  Data.Typer = MmioRead32 ((UINTN)Data.Distributor + ARM_GIC_ICDICTR);
  Data.MaxSpi = (UINT32)ARM_GIC_ICDICTR_GET_SPI_MAX_INTID (Data.Typer);
  Data.MaxExtSpi = (Data.Typer & ARM_GIC_ICDICTR_EXT_SPI_ENABLED) ?
                  (UINT32)ARM_GIC_ICDICTR_GET_EXT_SPI_MAX_INTID (Data.Typer) : 0;
  Data.IpccMask = 0;
  for (Index = 0; Index < sizeof (Irqs) / sizeof (Irqs[0]); Index++) {
    if (Irqs[Index] <= Data.MaxSpi) {
      Data.IpccMask |= (UINT32)(1U << Index);
    }
  }
  Status = gRT->SetVariable (L"Q2qGicDiag", &Guid,
             EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
             sizeof (Data), &Data);
  if (gST->ConOut != NULL && Q2Q_BDS_CONSOLE_DIAG) {
    Print (L"Q2Q GIC READ-ONLY: TYPER=%08x MAX_SPI=%u MAX_EXT=%u IPCC_MASK=%x VAR=%r\n",
           Data.Typer, Data.MaxSpi, Data.MaxExtSpi, Data.IpccMask, Status);
  }
}

STATIC
VOID
Q2qPublishSocInfoDiagnostic (VOID)
{
  EFI_GUID Guid = {0x7d7a1223, 0x2c79, 0x4d70, {0xb3, 0x5c, 0x80, 0x8f, 0xce, 0x6a, 0x10, 0x27}};
  struct {
    UINT32 Magic;
    UINT32 Version;
    UINT64 ItemAddress;
    UINT64 SosiValue;
    UINT64 SmemStatus;
    UINT64 TableStatus;
    UINT32 ItemSize;
    UINT32 Flags;
  } Data = {0};
  EFI_SMEM_PROTOCOL *Smem;
  EFI_ACPI_DESCRIPTION_HEADER *Table = NULL;
  VOID *Item = NULL;
  EFI_STATUS Status;
  UINTN Handle;
  UINTN Index;
  UINTN Matches = 0;
  UINT8 *Bytes;
  UINT8 Sum = 0;

  if (AsciiStrCmp ((CONST CHAR8 *)PcdGetPtr (PcdSmbiosSystemRetailModel), "q2q") != 0) {
    return;
  }
  Data.Magic = 0x31435351;
  Data.Version = 1;
  Status = gBS->LocateProtocol (&gEfiSMEMProtocolGuid, NULL, (VOID **)&Smem);
  if (!EFI_ERROR (Status)) {
    Status = Smem->GetFunc (137, &Data.ItemSize, &Item);
  }
  Data.SmemStatus = (UINT64)Status;
  Data.ItemAddress = (UINT64)(UINTN)Item;
  if (!EFI_ERROR (Status)) {
    Data.Flags |= 1U;
  }
  if ((Data.ItemAddress >= 0x80900000ULL) &&
      (Data.ItemAddress < 0x80B00000ULL) &&
      (Data.ItemSize >= 176) &&
      (Data.ItemSize <= 0x80B00000ULL - Data.ItemAddress)) {
    Data.Flags |= 2U;
  }
  Status = LocateTableBySignature (EFI_ACPI_3_0_DIFFERENTIATED_SYSTEM_DESCRIPTION_TABLE_SIGNATURE, &Table, &Handle);
  Data.TableStatus = (UINT64)Status;
  if (!EFI_ERROR (Status)) {
    if ((Table->Length >= sizeof (*Table)) && (Table->Length <= 4096)) {
      Bytes = (UINT8 *)Table;
      for (Index = 0; Index < Table->Length; Index++) {
        Sum = (UINT8)(Sum + Bytes[Index]);
      }
      if (Sum == 0) {
        Data.Flags |= 4U;
      }
      for (Index = sizeof (*Table); Index + 14 <= Table->Length; Index++) {
        if ((Bytes[Index] == 0x08) && (Bytes[Index + 1] == 'S') &&
            (Bytes[Index + 2] == 'O') && (Bytes[Index + 3] == 'S') &&
            (Bytes[Index + 4] == 'I') && (Bytes[Index + 5] == 0x0E)) {
          Matches++;
          Data.SosiValue = ReadUnaligned64 ((CONST UINT64 *)(Bytes + Index + 6));
        }
      }
      if (Matches == 1) {
        Data.Flags |= 8U;
        if ((Data.Flags & 3U) == 3U && Data.SosiValue == Data.ItemAddress) {
          Data.Flags |= 16U;
        }
      }
    }
    FreePool (Table);
  }
  Status = gRT->SetVariable (L"Q2qSocInfoDiag", &Guid,
             EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
             sizeof (Data), &Data);
  if (gST->ConOut != NULL && Q2Q_BDS_CONSOLE_DIAG) {
    Print (L"Q2Q SOCINFO RO: GET=%lx TABLE=%lx SIZE=%u FLAGS=%x\n",
           Data.SmemStatus, Data.TableStatus, Data.ItemSize, Data.Flags);
    Print (L"Q2Q SOCINFO RO: ITEM=%016lx SOSI=%016lx VAR=%r\n",
           Data.ItemAddress, Data.SosiValue, Status);
  }
}

STATIC
UINT32
Q2qCmdDbLookup (
  CONST UINT8 *Bytes,
  UINTN Size,
  CONST CHAR8 *Name,
  UINT16 *AuxVersion,
  UINT16 *AuxSize)
{
  UINTN Slot;
  UINTN Index;
  UINTN Offset;
  UINTN HeaderOffset;
  UINTN DataOffset;
  UINTN Count;
  UINTN AuxOffset;
  UINT64 Key;
  UINT16 Version;

  *AuxVersion = 0;
  *AuxSize = 0;
  if ((Size < 144) || (ReadUnaligned32 ((CONST UINT32 *)Bytes) != 1) ||
      (ReadUnaligned32 ((CONST UINT32 *)(Bytes + 4)) != 0x0C0330DB)) {
    return 4;
  }
  Key = ReadUnaligned64 ((CONST UINT64 *)Name);
  for (Slot = 0; Slot < 8; Slot++) {
    Offset = 8 + Slot * 16;
    HeaderOffset = ReadUnaligned16 ((CONST UINT16 *)(Bytes + Offset + 2));
    DataOffset = ReadUnaligned16 ((CONST UINT16 *)(Bytes + Offset + 4));
    Count = ReadUnaligned16 ((CONST UINT16 *)(Bytes + Offset + 6));
    Version = ReadUnaligned16 ((CONST UINT16 *)(Bytes + Offset + 8));
    if ((HeaderOffset > Size - 144) || (Count > (Size - 144 - HeaderOffset) / 24)) {
      return 2;
    }
    for (Index = 0; Index < Count; Index++) {
      Offset = 144 + HeaderOffset + Index * 24;
      if (ReadUnaligned64 ((CONST UINT64 *)(Bytes + Offset)) != Key) {
        continue;
      }
      *AuxVersion = Version;
      *AuxSize = ReadUnaligned16 ((CONST UINT16 *)(Bytes + Offset + 20));
      AuxOffset = ReadUnaligned16 ((CONST UINT16 *)(Bytes + Offset + 22));
      if ((DataOffset > Size - 144) || (AuxOffset > Size - 144 - DataOffset) ||
          (*AuxSize > Size - 144 - DataOffset - AuxOffset)) {
        return 2;
      }
      return ((Version >= 0x100) && (Version < 0x200) && (*AuxSize == 4)) ? 0 : 3;
    }
  }
  return 1;
}

STATIC
VOID
Q2qPublishCmdDbDiagnostic (VOID)
{
  EFI_GUID Guid = {0x13b49fe8, 0x7c4a, 0x4d71, {0x82, 0xb5, 0x9b, 0xb9, 0xae, 0x7c, 0x9e, 0x52}};
  struct {
    UINT32 Magic;
    UINT32 Version;
    UINT32 PublishedAddress;
    UINT32 PublishedSize;
    UINT32 Flags;
    UINT32 DtVersion;
    UINT32 DtMagic;
    UINT32 PublishedVersion;
    UINT32 PublishedMagic;
    struct {
      UINT32 Status;
      UINT16 AuxVersion;
      UINT16 AuxSize;
    } Probes[3];
    UINT32 Expected;
    UINT32 Good;
    UINT32 Missing;
    UINT32 Bad;
    UINT32 FirstIndex;
    UINT32 FirstStatus;
    UINT16 FirstAuxVersion;
    UINT16 FirstAuxSize;
  } Data = {0};
  CONST CHAR8 Names[3][8] = {"smpb5", "smpb11", "ldob1"};
  CONST CHAR8 PppNames[50][8] = {
    "smpb5", "smpb6", "smpb9", "smpb10",
    "smpc1", "smpc2", "smpc3", "smpc4", "smpc6", "smpc8", "smpc10",
    "smpe1", "smpe2", "smpe3", "ldob1", "ldob2", "ldob3", "ldob4",
    "ldoc1", "ldoc2", "ldoc3", "ldoc4", "ldoc5", "ldoc6", "ldoc7", "ldoc8", "ldoc9",
    "ldoc10", "ldoc11", "ldoc12", "ldoc13",
    "ldoe1", "ldoe2", "ldoe3", "ldoe4", "ldoe5", "ldoe6", "ldoe7",
    "lnbclka2", "rfclka1", "rfclka2", "bobc1",
    "ldob5", "ldob6", "ldob7", "ldob8", "ldob9", "ldod1", "smpb11", "smpb12"
  };
  CONST UINT16 PppIds[50] = {
    24, 25, 28, 29, 30, 31, 32, 33, 35, 37, 39, 40, 41, 42, 89, 90, 91, 92,
    93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105,
    111, 112, 113, 114, 115, 116, 117, 143, 145, 146, 208,
    226, 227, 228, 229, 230, 252, 312, 313
  };
  CHAR8 FirstName[9] = "none";
  UINT16 AuxVersion;
  UINT16 AuxSize;
  UINT32 Result;
  CONST UINT8 *Bytes = (CONST UINT8 *)(UINTN)0x80860000;
  EFI_STATUS Status;
  UINTN Index;

  if (AsciiStrCmp ((CONST CHAR8 *)PcdGetPtr (PcdSmbiosSystemRetailModel), "q2q") != 0) {
    return;
  }
  Data.Magic = 0x31424443;
  Data.Version = 2;
  Data.Expected = 50;
  Data.FirstIndex = 0xFFFFFFFFU;
  Data.PublishedAddress = MmioRead32 (0x0C3F000C);
  Data.PublishedSize = MmioRead32 (0x0C3F0010);
  Data.DtVersion = ReadUnaligned32 ((CONST UINT32 *)Bytes);
  Data.DtMagic = ReadUnaligned32 ((CONST UINT32 *)(Bytes + 4));
  if ((Data.DtVersion == 1) && (Data.DtMagic == 0x0C0330DB)) {
    Data.Flags |= 1U;
  }
  if ((Data.PublishedAddress >= 0x80860000U) && (Data.PublishedAddress < 0x80880000U) &&
      (Data.PublishedSize >= 144) && (Data.PublishedSize <= 0x80880000U - Data.PublishedAddress)) {
    Data.Flags |= 2U;
    Bytes = (CONST UINT8 *)(UINTN)Data.PublishedAddress;
    Data.PublishedVersion = ReadUnaligned32 ((CONST UINT32 *)Bytes);
    Data.PublishedMagic = ReadUnaligned32 ((CONST UINT32 *)(Bytes + 4));
    if ((Data.PublishedVersion == 1) && (Data.PublishedMagic == 0x0C0330DB)) {
      Data.Flags |= 4U;
    }
  }
  if ((Data.PublishedAddress == 0x80860000U) && (Data.PublishedSize == 0x20000U)) {
    Data.Flags |= 8U;
  }
  for (Index = 0; Index < 3; Index++) {
    Data.Probes[Index].Status = Q2qCmdDbLookup ((CONST UINT8 *)(UINTN)0x80860000, 0x20000,
                                Names[Index], &Data.Probes[Index].AuxVersion, &Data.Probes[Index].AuxSize);
  }
  for (Index = 0; Index < Data.Expected; Index++) {
    AuxVersion = 0;
    AuxSize = 0;
    Result = ((Data.Flags & 6U) == 6U) ?
      Q2qCmdDbLookup ((CONST UINT8 *)(UINTN)Data.PublishedAddress, Data.PublishedSize,
        PppNames[Index], &AuxVersion, &AuxSize) : 4;
    if (Result == 0) {
      Data.Good++;
    } else {
      if (Result == 1) {
        Data.Missing++;
      } else {
        Data.Bad++;
      }
      if (Data.FirstIndex == 0xFFFFFFFFU) {
        UINTN Character;
        Data.FirstIndex = PppIds[Index];
        Data.FirstStatus = Result;
        Data.FirstAuxVersion = AuxVersion;
        Data.FirstAuxSize = AuxSize;
        for (Character = 0; Character < 8; Character++) {
          FirstName[Character] = PppNames[Index][Character];
        }
        FirstName[8] = 0;
      }
    }
  }
  Status = gRT->SetVariable (L"Q2qCmdDbDiag", &Guid,
             EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Data), &Data);
  if (gST->ConOut != NULL && Q2Q_BDS_CONSOLE_DIAG) {
    Print (L"Q2Q CMDDB RO: PUB=%08x SIZE=%x FLAGS=%x VAR=%r\n",
           Data.PublishedAddress, Data.PublishedSize, Data.Flags, Status);
    Print (L"Q2Q CMDDB RO: DT_VER=%u DT_MAGIC=%08x PUB_VER=%u PUB_MAGIC=%08x\n",
           Data.DtVersion, Data.DtMagic, Data.PublishedVersion, Data.PublishedMagic);
    for (Index = 0; Index < 3; Index++) {
      Print (L"Q2Q CMDDB RO: %a STATUS=%u AUX_VER=%x AUX_SIZE=%u\n",
             Names[Index], Data.Probes[Index].Status, Data.Probes[Index].AuxVersion, Data.Probes[Index].AuxSize);
    }
    Print (L"Q2Q PPP CMDDB: TOTAL=%u GOOD=%u MISS=%u BAD=%u\n",
           Data.Expected, Data.Good, Data.Missing, Data.Bad);
    Print (L"Q2Q PPP CMDDB: FIRST=%a ID=%u STATUS=%u VER=%x SIZE=%u\n",
           FirstName, Data.FirstIndex, Data.FirstStatus, Data.FirstAuxVersion, Data.FirstAuxSize);
  }
}

STATIC
VOID
DummyNotify (
  IN EFI_EVENT Event,
  IN VOID     *Context) 
{
  return;
}

//
// q2q ct14 (2026-11-17): cover touch I2C (SE17 = QUP2 SE3, GSI-only) runs in GPI mode; qcgpi8350 hands the GSI
// PHYSICAL ring/buffer addresses (MmGetPhysicalAddress), but Windows here has no APPS SMMU driver (no MMU0 devnode),
// the detach left only the MDP streams (+ the Wi-Fi PCIe bypass) and sCR0.USFCFG = 1: the QUP2 GSI stream 0x5F6
// (Linux sm8350 gpi_dma2 iommus, qcsmmu8350.inf client 0x12 CB 0x45) faults, so no TRE is ever fetched (ct12/ct13:
// every transfer times out). Same proven pattern as the Wi-Fi block (stages 15-17): lowest free SMR, exact SID, mask 0,
// S2CR TRANS -> own bypass context bank NumCb-2 (SCTLR = 0, CBAR S1_TRANS_S2_BYPASS; v2, ct15). Published as the volatile variable Q2qQupSmmu (BS|RT, 96 bytes).
//
STATIC
VOID
Q2qQupSmmuBypass (VOID)
{
  EFI_GUID DataGuid = {0x6ef51788, 0x4962, 0x49a4, {0xa7, 0x03, 0xc2, 0x94, 0xc3, 0xf1, 0x73, 0x6e}};
  struct {
    UINT32 Magic, Version, Stage, Flags;
    UINT32 Sid, Scr0, Idr0, Idr1;
    UINT32 NumSmr, NumCb, BypassCb, FreeIndex;
    UINT32 MatchIndex, SctlrBefore, CbarBefore, CbUsers;
    UINT32 SctlrAfter, CbarAfter, S2crAfter, SmrAfter;
    UINT32 GfsrBefore, GfsrAfter, Valid, Reserved;
  } Qup;
  UINT32 Item;
  UINT32 SmrValue;
  UINT32 S2crValue;
  UINTN  CbBase = 0;
  STATIC_ASSERT (sizeof (Qup) == 96, "QUP SMMU report ABI mismatch");

  ZeroMem (&Qup, sizeof (Qup));
  Qup.Magic = 0x51533251;
  Qup.Version = 2;
  Qup.Sid = 0x5f6;
  Qup.BypassCb = MAX_UINT32;
  Qup.FreeIndex = MAX_UINT32;
  Qup.MatchIndex = MAX_UINT32;
  Qup.Scr0 = MmioRead32 (0x15000000);
  Qup.Idr0 = MmioRead32 (0x15000020);
  Qup.Idr1 = MmioRead32 (0x15000024);
  Qup.GfsrBefore = MmioRead32 (0x15000048);
  Qup.NumSmr = Qup.Idr0 & 0xff;
  Qup.NumCb = Qup.Idr1 & 0xff;
  if ((Qup.Idr0 & BIT27) && Qup.NumSmr != 0 && Qup.NumSmr <= 96 && Qup.NumCb != 0 && Qup.NumCb <= 128 && (Qup.Idr1 & BIT31) == 0) {
    Qup.Stage = 1;
    Qup.BypassCb = Qup.NumCb - 2;
    CbBase = 0x15000000 + ((UINTN)1 << (((Qup.Idr1 >> 28) & 7) + 13)) + (UINTN)Qup.BypassCb * 0x1000;
  }
  if (Qup.Stage == 1 && CbBase + 0x1000 <= 0x15100000) {
    Qup.Stage = 2;
    Qup.CbarBefore = MmioRead32 (0x15001000 + Qup.BypassCb * 4);
    Qup.SctlrBefore = MmioRead32 (CbBase);
    for (Item = 0; Item < Qup.NumSmr; Item++) {
      SmrValue = MmioRead32 (0x15000800 + Item * 4);
      if (SmrValue & BIT31) {
        S2crValue = MmioRead32 (0x15000c00 + Item * 4);
        Qup.Valid++;
        if ((S2crValue & 0x30000) == 0 && (S2crValue & 0xff) == Qup.BypassCb) {
          Qup.CbUsers++;
        }
        if (Qup.MatchIndex == MAX_UINT32 && ((SmrValue ^ Qup.Sid) & ~(SmrValue >> 16) & 0x7fff) == 0) {
          Qup.MatchIndex = Item;
        }
      } else if (Qup.FreeIndex == MAX_UINT32) {
        Qup.FreeIndex = Item;
      }
    }
    // Own bank, unused and disabled: SCTLR = 0 (M = 0: no stage-1 translation, incoming memory attributes kept,
    // i.e. the QUP's non-coherent transactions; ct14 reused the Wi-Fi bank with SCTLR 0x0a5f0000 = forced
    // cacheable/outer-shareable/allocate attributes and bugchecked WHEA_UNCORRECTABLE_ERROR once the GSI ran).
    if (Qup.MatchIndex == MAX_UINT32 && Qup.FreeIndex != MAX_UINT32 && Qup.CbUsers == 0 && (Qup.SctlrBefore & BIT0) == 0) {
      Qup.Stage = 3;
      MmioWrite32 (CbBase, 0);
      MmioWrite32 (0x15001000 + Qup.BypassCb * 4, 0x00010000);
      MmioWrite32 (0x15000c00 + Qup.FreeIndex * 4, Qup.BypassCb);
      MmioWrite32 (0x15000800 + Qup.FreeIndex * 4, BIT31 | Qup.Sid);
      Qup.SmrAfter = MmioRead32 (0x15000800 + Qup.FreeIndex * 4);
      Qup.S2crAfter = MmioRead32 (0x15000c00 + Qup.FreeIndex * 4);
      Qup.SctlrAfter = MmioRead32 (CbBase);
      Qup.CbarAfter = MmioRead32 (0x15001000 + Qup.BypassCb * 4);
      Qup.GfsrAfter = MmioRead32 (0x15000048);
      if (Qup.SmrAfter == (BIT31 | Qup.Sid) && (Qup.S2crAfter & 0x300ff) == Qup.BypassCb &&
          Qup.SctlrAfter == 0 && ((Qup.CbarAfter >> 16) & 3) == 1) {
        Qup.Stage = 4;
      }
    }
  }
  Qup.Flags |= Qup.Stage == 4 ? BIT0 : 0;
  gRT->SetVariable (L"Q2qQupSmmu", &DataGuid,
    EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Qup), &Qup);
}

//
// q2q hypothesis B (2026-11-17): put the cover-touch SE17 (QUP2 SE3, 0x88C000) in FIFO mode so qci2c8350 takes its FIFO
// path (it reads GENI_IF_DISABLE_RO bit0 at start; SE17 comes GSI-only from the boot firmware). Linux
// qcom-geni-se.c geni_load_se_fw/geni_configure_xfer_mode: SE_FIFO_IF_DISABLE (0x2008) bit0 = 0, SE_GENI_DMA_MODE_EN
// (0x258) bit0 = 0, SE_IRQ_EN (0xE1C) = DMA_RX|DMA_TX|GENI_M|GENI_S, SE_GSI_EVENT_EN (0xE18) = 0. Only when every QUP2
// clock reports on through the clock protocol and the loaded SE firmware is I2C (GENI_FW_REVISION_RO protocol 3).
// Published as Q2qSe17Fifo (BS|RT, 64 bytes). Built only with Q2Q_SE17_FIFO = 1.
//
#ifndef Q2Q_QUP_SMMU_BYPASS
#define Q2Q_QUP_SMMU_BYPASS  0
#endif
#ifndef Q2Q_SE17_FIFO
#define Q2Q_SE17_FIFO  0
#endif

STATIC
VOID
Q2qSe17FifoMode (VOID)
{
  EFI_GUID DataGuid = {0x6ef51788, 0x4962, 0x49a4, {0xa7, 0x03, 0xc2, 0x94, 0xc3, 0xf1, 0x73, 0x6e}};
  EFI_GUID ClockGuid = EFI_CLOCK_PROTOCOL_GUID;
  EFI_CLOCK_PROTOCOL *Clock = NULL;
  CONST CHAR8 *Names[] = {"gcc_qupv3_wrap_2_m_ahb_clk", "gcc_qupv3_wrap_2_s_ahb_clk", "gcc_qupv3_wrap2_core_2x_clk",
    "gcc_qupv3_wrap2_core_clk", "gcc_qupv3_wrap2_s3_clk"};
  struct {
    UINT32 Magic, Version, Stage, ClockMask;
    UINT32 IfDisableBefore, FifoDisableBefore, DmaModeBefore, IrqEnBefore;
    UINT32 GsiEventBefore, FwRevision, IfDisableAfter, FifoDisableAfter;
    UINT32 DmaModeAfter, IrqEnAfter, GsiEventAfter, Reserved;
  } Fifo;
  UINTN  Se = 0x88C000;
  UINTN  Id;
  UINTN  Index;
  BOOLEAN On;
  STATIC_ASSERT (sizeof (Fifo) == 64, "SE17 FIFO report ABI mismatch");

  ZeroMem (&Fifo, sizeof (Fifo));
  Fifo.Magic = 0x46533251;
  Fifo.Version = 1;
  if (EFI_ERROR (gBS->LocateProtocol (&ClockGuid, NULL, (VOID **)&Clock)) || Clock == NULL ||
      Clock->Version != EFI_CLOCK_PROTOCOL_VERSION || Clock->GetClockID == NULL || Clock->EnableClock == NULL ||
      Clock->IsClockOn == NULL) {
    goto Publish;
  }
  Fifo.Stage = 1;
  for (Index = 0; Index < ARRAY_SIZE (Names); Index++) {
    On = FALSE;
    if (!EFI_ERROR (Clock->GetClockID (Clock, Names[Index], &Id)) && !EFI_ERROR (Clock->EnableClock (Clock, Id)) &&
        !EFI_ERROR (Clock->IsClockOn (Clock, Id, &On)) && On) {
      Fifo.ClockMask |= 1U << Index;
    }
  }
  if (Fifo.ClockMask != (1U << ARRAY_SIZE (Names)) - 1) {
    goto Publish;
  }
  Fifo.Stage = 2;
  Fifo.IfDisableBefore = MmioRead32 (Se + 0x64);
  Fifo.FwRevision = MmioRead32 (Se + 0x68);
  Fifo.FifoDisableBefore = MmioRead32 (Se + 0x2008);
  Fifo.DmaModeBefore = MmioRead32 (Se + 0x258);
  Fifo.IrqEnBefore = MmioRead32 (Se + 0xE1C);
  Fifo.GsiEventBefore = MmioRead32 (Se + 0xE18);
  if (((Fifo.FwRevision >> 8) & 0xFF) != 3) {
    goto Publish;
  }
  Fifo.Stage = 3;
  MmioWrite32 (Se + 0x2008, Fifo.FifoDisableBefore & ~BIT0);
  MmioWrite32 (Se + 0x258, Fifo.DmaModeBefore & ~BIT0);
  MmioWrite32 (Se + 0xE18, 0);
  MmioWrite32 (Se + 0xE1C, BIT0 | BIT1 | BIT2 | BIT3);
  Fifo.IfDisableAfter = MmioRead32 (Se + 0x64);
  Fifo.FifoDisableAfter = MmioRead32 (Se + 0x2008);
  Fifo.DmaModeAfter = MmioRead32 (Se + 0x258);
  Fifo.IrqEnAfter = MmioRead32 (Se + 0xE1C);
  Fifo.GsiEventAfter = MmioRead32 (Se + 0xE18);
  if ((Fifo.IfDisableAfter & BIT0) == 0) {
    Fifo.Stage = 4;
  }
Publish:
  gRT->SetVariable (L"Q2qSe17Fifo", &DataGuid,
    EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof (Fifo), &Fifo);
}

// q2q 2026-11-18 (user feedback E): the ABL continuous splash scans the COVER panel out of the same buffer as the
// inner one (Windows KMD reads at load: VIG2/VIG3 SRC0_ADDR 0xE4000000, stride 0x2280, source y 1768, two 416x2268
// halves), i.e. the rows below the 2208x1768 UEFI frame. Nothing in the UEFI touches those rows, so the cover kept
// the Samsung logo until Windows. Only memory writes inside "Display Reserved" (no MDP/DSI register access): the
// cover keeps scanning, now black (the region is WRITE_THROUGH in the UEFI map). The variable Q2qCoverBlank
// (BS|RT, volatile, the Q2q diagnostics GUID) records base/offset/bytes.
STATIC
VOID
Q2qCoverBlank (VOID)
{
  EFI_MEMORY_REGION_DESCRIPTOR Region;
  UINT64                       Info[3];
  UINT64                       Stride, First, Bytes;
  EFI_GUID                     DataGuid = {0x6ef51788, 0x4962, 0x49a4, {0xa7, 0x03, 0xc2, 0x94, 0xc3, 0xf1, 0x73, 0x6e}};

  ZeroMem (&Region, sizeof (Region));
  ZeroMem (Info, sizeof (Info));
  if (EFI_ERROR (LocateMemoryRegionByName ("Display Reserved", &Region)) || Region.Address == 0) {
    Info[0] = MAX_UINT64;
  } else {
    Stride = (UINT64)PcdGet32 (PcdFrameBufferWidth) * 4;            // 2208 x 4 = 0x2280
    First  = Stride * PcdGet32 (PcdFrameBufferHeight);              // row 1768: first cover row
    Bytes  = Stride * 2268;                                          // the cover's 2268 rows
    if (Stride == 0x2280 && First + Bytes <= Region.Length) {
      SetMem32 ((VOID *)(UINTN)(Region.Address + First), (UINTN)Bytes, 0xFF000000);  // opaque black (B8G8R8A8)
      Info[0] = Region.Address;
      Info[1] = First;
      Info[2] = Bytes;
    } else {
      Info[0] = MAX_UINT64 - 1;
      Info[1] = Region.Length;
      Info[2] = Stride;
    }
  }
  gRT->SetVariable (L"Q2qCoverBlank", &DataGuid, EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
    sizeof (Info), Info);
}

EFI_HANDLE
EFIAPI
DeviceBootManagerBeforeConsole (
  OUT EFI_DEVICE_PATH_PROTOCOL  **DevicePath,
  OUT BDS_CONSOLE_CONNECT_ENTRY **PlatformConsoles)
{
  Q2qCoverBlank ();
  return NULL;
}

EFI_DEVICE_PATH_PROTOCOL**
EFIAPI
DeviceBootManagerAfterConsole ()
{
  EFI_STATUS Status;
  EFI_EVENT  InitEvent;

  Q2qPublishSocInfoDiagnostic ();
  Q2qPublishCmdDbDiagnostic ();
  Q2qPublishGicDiagnostic ();
  Q2qPublishTouchPowerDiagnostic ();
  if (Q2Q_QUP_SMMU_BYPASS) {
    Q2qQupSmmuBypass ();
  }
  if (Q2Q_SE17_FIFO) {
    Q2qSe17FifoMode ();
  }

  // Create SD Card Init Event
  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, DummyNotify, NULL, &gSdCardInitGuid, &InitEvent);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "%a: Failed to Create SD Card Init Event! Status = %r\n", __FUNCTION__, Status));
    return NULL;
  }

  // Init SD Card
  gBS->SignalEvent (InitEvent);
  gBS->CloseEvent  (InitEvent);

  return NULL;
}

EFI_DEVICE_PATH_PROTOCOL**
EFIAPI
DeviceBootManagerOnDemandConInConnect ()
{
  EFI_STATUS Status;
  EFI_EVENT  InitEvent;

  // Create USB Controller Start Event
  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, DummyNotify, NULL, &gUsbControllerInitGuid, &InitEvent);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "%a: Failed to Create USB Port Controller Start Event! Status = %r\n", __FUNCTION__, Status));
    return NULL;
  }

  // Start USB Controller
  gBS->SignalEvent (InitEvent);
  gBS->CloseEvent  (InitEvent);

  return NULL;
}

VOID
EFIAPI
DeviceBootManagerProcessBootCompletion (OUT EFI_BOOT_MANAGER_LOAD_OPTION *BootOption)
{
  return;
}

EFI_STATUS
EFIAPI
DeviceBootManagerPriorityBoot (IN OUT EFI_BOOT_MANAGER_LOAD_OPTION *BootOption)
{
  return EFI_SUCCESS;
}

VOID
EFIAPI
DeviceBootManagerUnableToBoot ()
{
  return;
}

VOID
EFIAPI
DeviceBootManagerBdsEntry ()
{
  // Protect Shared RFS Area
  ProtectRfsSharedArea ();
}
