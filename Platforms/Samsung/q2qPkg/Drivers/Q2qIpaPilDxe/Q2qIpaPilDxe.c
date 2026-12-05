/** @file
  q2q (Galaxy Z Fold3, SM-F926B) IPA core clock vote, 2026-11-24 (ipa12 trial driver).

  Windows resets the SoC on the first read of an IPA register (ipa2-ipa11): the IPA core clock is the RPMh BCM "IP0"
  (cmd-db, read on this phone: addr 0x5007C, unit 40, width 8, VCD 7) and nothing in Windows votes it in a way that
  reaches the BCM. The Samsung kernel turns it on with clk-rpmh (DT qcom,ipa@1e00000 clocks = clock_rpmh RPMH_IPA_CLK,
  DEFINE_CLK_RPMH_BCM(lahaina, ipa, "IP0")): prepare + set_rate(60 MHz svs2) = one active-only BCM command from the
  HLOS DRV (apps_rsc drv-2): addr 0x5007C, data BCM_TCS_CMD(commit 1, valid 1, x 0, y 60e6 / (40 * 1000) = 1500).

  This driver sends exactly that one command, once, at ReadyToBoot, through one TCS of the APPS RSC DRV2 used as an AMC
  (register layout of Linux rpmh-rsc ver 2.x, DT: drv-2 0x18220000, tcs-offset 0xd00, 2 active + 3 sleep + 3 wake):
  only if the RSC reports major version 2, 8 TCS for DRV2, and a TCS that is idle, unconfigured (CMD_ENABLE 0,
  CONTROL 0) and has its IRQ disabled (no firmware ISR can see the completion). A BCM vote stays latched in the BCM for
  this DRV until the DRV sends another vote for IP0. Nothing is read from the IPA or the BCM status block here.
  Result: volatile variable Q2qIpaVote (BS|RT), read back by the Windows hook.

  Q2qIpaPilDxe (2026-11-24, ipa19) = Q2qIpaVoteDxe (same vote, same result layout, Version 2 with fields appended) plus
  ONE optional step after a completed vote: the IPA GSI firmware (PAS 15) is loaded by Qualcomm's own UEFI loader,
  PILDxe, through its protocol (1f4f1da3-4d8d-4894-ba2a-13d3207f9739, +0x08 ProcessPilImage(CHAR16 *Name), as used by
  SPSSDxe), with the [IPA] entry of the image's uefipil.cfg (ipa_fws.mdt/.b00-.b04 on the ESP, 0x8B510000+0xA000,
  SubsysID 15). Windows itself gets PAS_INIT rejected (TrEE 0xFFCFFFF6, qcpil 0xFFCFFFBB). The step is ONE-SHOT: it only
  runs if \q2q\ipa-pil.once exists on a FAT volume, and that file is deleted (and its absence checked) BEFORE the load, so
  a hang or reset during the load cannot repeat at the next boot. Without the marker this driver is Q2qIpaVoteDxe.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/IoLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/BlockIo.h>
#include <Protocol/EFIScm.h>

#define DRV2_BASE            0x18220000UL
#define TCS_BASE             (DRV2_BASE + 0xD00)
#define TCS_STRIDE           0x2A0
#define CMD_STRIDE           0x14
#define RSC_DRV_ID           0x00
#define DRV_PRNT_CHLD_CONFIG 0x0C
#define IRQ_ENABLE           0x00
#define IRQ_STATUS           0x04
#define IRQ_CLEAR            0x08
#define TCS_WAIT_FOR_CMPL    0x10
#define TCS_CONTROL          0x14
#define TCS_STATUS           0x18
#define TCS_CMD_ENABLE       0x1C
#define CMD_MSGID            0x30
#define CMD_ADDR             0x34
#define CMD_DATA             0x38
#define CMD_STATUS           0x3C

#define AMC_MODE_ENABLE      BIT16
#define AMC_MODE_TRIGGER     BIT24
#define MSGID_VALUE          (8 | BIT8 | BIT16)     // CMD_MSGID_LEN | CMD_MSGID_RESP_REQ | CMD_MSGID_WRITE
#define CMD_STATUS_ISSUED    BIT8
#define CMD_STATUS_COMPL     BIT16

#define IP0_ADDR             0x5007CUL
#define IP0_DATA             ((1UL << 30) | (1UL << 29) | 1500UL)   // 0x600005DC

#define EXPECTED_TCS         8

#define TCS_REG(Tcs, Reg)    (TCS_BASE + (Reg) + (UINTN)(Tcs) * TCS_STRIDE)
#define CMD_REG(Tcs, Reg)    (TCS_REG (Tcs, Reg))   // command 0 only

STATIC EFI_GUID  mQ2qVarGuid = { 0x2e819bca, 0x9385, 0x44b1, { 0xad, 0xca, 0x98, 0x07, 0xa2, 0x9c, 0x1d, 0x89 } };
STATIC EFI_GUID  mReadyToBootGuid = { 0x7ce88fb3, 0x4bd7, 0x4679, { 0x87, 0xa8, 0xa8, 0xd8, 0xde, 0xe5, 0x0d, 0x2b } };

#define Q2Q_OK               0
#define Q2Q_BAD_VERSION      1
#define Q2Q_BAD_CONFIG       2
#define Q2Q_NO_FREE_TCS      3
#define Q2Q_TIMEOUT          4
#define Q2Q_NOT_COMPLETED    5
#define Q2Q_NOT_RUN          0xFFFFFFFF

#pragma pack(1)
typedef struct {
  UINT32  Version;              // 1
  UINT32  Result;               // Q2Q_*
  UINT32  DrvId;                // RSC_DRV_ID of drv-2
  UINT32  Config;               // DRV_PRNT_CHLD_CONFIG
  UINT32  NumTcs;               // decoded for drv 2
  UINT32  Ncpt;                 // commands per TCS
  UINT32  IrqEnable;
  UINT32  IrqStatusBefore;
  UINT32  Control[EXPECTED_TCS];
  UINT32  Status[EXPECTED_TCS];
  UINT32  CmdEnable[EXPECTED_TCS];
  UINT32  Cmd0Addr[EXPECTED_TCS];
  UINT32  Cmd0Data[EXPECTED_TCS];
  UINT32  Tcs;                  // TCS used, 0xFF none
  UINT32  Addr;                 // IP0_ADDR
  UINT32  Data;                 // IP0_DATA
  UINT32  Polls;                // 10 us polls until done
  UINT32  CmdStatusAfter;
  UINT32  TcsStatusAfter;
  UINT32  IrqStatusAfter;
  UINT32  ControlAfterCleanup;
  UINT32  CmdEnableAfterCleanup;
  // Version 2 (ipa19), appended
  UINT32  PilStage;             // 0 not reached, 1 looking for marker, 2 no marker (nothing done), 3 marker not deleted
                                // (nothing loaded), 4 marker deleted, load called, 5 load returned, 6 no PIL protocol
  UINT32  FsHandles;
  UINT32  MarkerVolume;         // index of the FAT volume that held the marker
  UINT32  DeleteStatus;         // low 32 bits of EFI_STATUS
  UINT32  RecheckStatus;        // open after delete, must be NOT_FOUND
  UINT32  LocateStatus;
  UINT32  PilRevision;
  UINT32  PilStatusLow;         // ProcessPilImage(L"IPA") result
  UINT32  PilStatusHigh;
  // Version 3 (ipa19b): ipa19 saw ONE file system at ReadyToBoot and not the ESP marker
  UINT32  BlkHandles;           // BlockIo handles connected (recursive) before the search
  UINT32  OpenStatus[4];        // marker open result on the first four file systems
  // Version 4 (ipa19c): own SCM load instead of PILDxe (Q2Q_OWN_SCM_LOAD); TZ x0/x1 low 32 bits per step
  UINT32  OwnStage;             // 1 scm, 2 volume, 3 mdt, 4 is_supported, 5 init sent, 6 init back, 7 mem_setup back, 8 copied, 9 auth back
  UINT32  ScmLocate;
  UINT32  FileStatus;
  UINT32  MdtSize;
  UINT32  Copied;
  UINT32  SupStatus;
  UINT32  Sup0;
  UINT32  Sup1;
  UINT32  InitStatus;
  UINT32  Init0;
  UINT32  Init1;
  UINT32  MemStatus;
  UINT32  Mem0;
  UINT32  Mem1;
  UINT32  AuthStatus;
  UINT32  Auth0;
  UINT32  Auth1;
  UINT32  ShutStatus;
  UINT32  Shut0;
  UINT32  Shut1;
  // Version 5 (ipa19d): CE0 BCM vote before PAS_INIT (Q2Q_CE_VOTE)
  UINT32  CeResult;             // Q2Q_* of the vote, 0xFFFFFFFF not built/not reached
  UINT32  CeTcs;
  UINT32  CeCmdStatus;
  // Version 6 (ipa19e): modem PAS 4 INIT + SHUTDOWN control before the IPA INIT (Q2Q_PAS_CONTROL)
  UINT32  CtlFile;
  UINT32  CtlSize;
  UINT32  CtlInitStatus;
  UINT32  CtlInit0;
  UINT32  CtlInit1;
  UINT32  CtlShutStatus;
  UINT32  CtlShut0;
  UINT32  CtlShut1;
  // Version 7 (ipa19f): PAS_SHUTDOWN(15) before PAS_INIT(15) (Q2Q_PRE_SHUTDOWN); success checks use the EFI status only
  UINT32  PreShutStatus;
  UINT32  PreShut0;
  UINT32  PreShut1;
} Q2Q_IPA_VOTE_RESULT;
#pragma pack()

typedef EFI_STATUS (EFIAPI *Q2Q_PIL_PROCESS_IMAGE)(IN CHAR16 *Name);
typedef struct {
  UINT64                   Revision;
  Q2Q_PIL_PROCESS_IMAGE    ProcessPilImage;
} Q2Q_PIL_PROTOCOL;

STATIC EFI_GUID   mPilGuid = { 0x1f4f1da3, 0x4d8d, 0x4894, { 0xba, 0x2a, 0x13, 0xd3, 0x20, 0x7f, 0x97, 0x39 } };
STATIC EFI_EVENT  mEvent;

STATIC
VOID
Publish (
  IN Q2Q_IPA_VOTE_RESULT  *Result
  )
{
  gRT->SetVariable (
         L"Q2qIpaVote",
         &mQ2qVarGuid,
         EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
         sizeof (*Result),
         Result
         );
}

STATIC
VOID
SetTrigger (
  IN UINTN    Tcs,
  IN BOOLEAN  Trigger
  )
{
  UINT32  Enable;

  // Same order as Linux rpmh-rsc __tcs_set_trigger().
  Enable  = MmioRead32 (TCS_REG (Tcs, TCS_CONTROL));
  Enable &= ~AMC_MODE_TRIGGER;
  MmioWrite32 (TCS_REG (Tcs, TCS_CONTROL), Enable);
  Enable &= ~AMC_MODE_ENABLE;
  MmioWrite32 (TCS_REG (Tcs, TCS_CONTROL), Enable);
  if (Trigger) {
    Enable = AMC_MODE_ENABLE;
    MmioWrite32 (TCS_REG (Tcs, TCS_CONTROL), Enable);
    Enable |= AMC_MODE_TRIGGER;
    MmioWrite32 (TCS_REG (Tcs, TCS_CONTROL), Enable);
  }
}

// One-shot marker: TRUE only if \q2q\ipa-pil.once existed and is gone now.
STATIC
BOOLEAN
ConsumeMarker (
  IN OUT Q2Q_IPA_VOTE_RESULT          *R,
  OUT EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  **MarkerFs
  )
{
  EFI_HANDLE                       *Handles;
  UINTN                            Count;
  UINTN                            Index;
  EFI_STATUS                       Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs;
  EFI_FILE_PROTOCOL                *Root;
  EFI_FILE_PROTOCOL                *File;
  BOOLEAN                          Consumed;

  R->PilStage = 1;
  Consumed    = FALSE;
  Handles     = NULL;
  Count       = 0;
  // The ESP is not necessarily connected yet at ReadyToBoot: connect every BlockIo handle so FAT binds to it.
  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &Count, &Handles))) {
    R->BlkHandles = (UINT32)Count;
    for (Index = 0; Index < Count; Index++) {
      gBS->ConnectController (Handles[Index], NULL, NULL, TRUE);
    }

    gBS->FreePool (Handles);
  }

  Handles = NULL;
  Count   = 0;
  Status      = gBS->LocateHandleBuffer (ByProtocol, &gEfiSimpleFileSystemProtocolGuid, NULL, &Count, &Handles);
  R->FsHandles = (UINT32)Count;
  if (EFI_ERROR (Status)) {
    R->PilStage = 2;
    return FALSE;
  }

  R->PilStage = 2;
  for (Index = 0; Index < Count; Index++) {
    if (EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs))) {
      continue;
    }

    if (EFI_ERROR (Fs->OpenVolume (Fs, &Root))) {
      continue;
    }

    Status = Root->Open (Root, &File, L"\\q2q\\ipa-pil.once", EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
    if (Index < 4) {
      R->OpenStatus[Index] = (UINT32)Status;
    }

    if (EFI_ERROR (Status)) {
      Root->Close (Root);
      continue;
    }

    R->MarkerVolume = (UINT32)Index;
    *MarkerFs       = Fs;
    Status          = File->Delete (File);          // closes the handle in every case
    R->DeleteStatus = (UINT32)Status;
    Root->Flush (Root);
    Status           = Root->Open (Root, &File, L"\\q2q\\ipa-pil.once", EFI_FILE_MODE_READ, 0);
    R->RecheckStatus = (UINT32)Status;
    if (!EFI_ERROR (Status)) {
      File->Close (File);
    }

    Root->Close (Root);
    if ((R->DeleteStatus == (UINT32)EFI_SUCCESS) && (Status == EFI_NOT_FOUND)) {
      Consumed = TRUE;
    } else {
      R->PilStage = 3;
    }

    break;
  }

  if (Handles != NULL) {
    gBS->FreePool (Handles);
  }

  return Consumed;
}

#ifdef Q2Q_OWN_SCM_LOAD
#define PAS_ID_IPA        15
#define IPA_REGION_BASE   0x8B510000UL     // DT pil_ipa_gsi_region; Mu "PIL Reserved", mapped uncached
#define IPA_REGION_SIZE   0xA000UL
#define SMC_PAS_SUPPORTED 0x02000207       // TZ_SYSCALL_CREATE_SMC_ID (TZ_OWNER_SIP, TZ_SVC_PIL, 7)
#define SMC_PAS_INIT      0x02000201
#define SMC_PAS_MEM_SETUP 0x02000202
#define SMC_PAS_AUTH      0x02000205
#define SMC_PAS_SHUTDOWN  0x02000206
#define MDT_MAX           0x4000
#define SEG_MAX           0x8000

STATIC
VOID
CleanToPoc (
  IN VOID   *Buffer,
  IN UINTN  Length
  )
{
  UINTN  Addr;

  for (Addr = (UINTN)Buffer & ~(UINTN)63; Addr < (UINTN)Buffer + Length; Addr += 64) {
    __asm__ __volatile__ ("dc civac, %0" : : "r" (Addr) : "memory");
  }

  __asm__ __volatile__ ("dsb sy" : : : "memory");
}

#ifdef Q2Q_CE_VOTE
// ipa19d: the Samsung kernel votes crypto -> DDR bandwidth (pil_scm_pas, interconnect 0x25 -> 0x200) around every
// PAS_INIT (subsys-pil-tz scm_pas_enable_bw). The crypto clock is the BCM "CE0" (cmd-db on this phone: addr 0x50078,
// unit 7935, width 8, VCD 6). One active vote from DRV2, exactly like IP0 (any non-zero vote turns CE0 on; 1 = the
// lowest level), on the same kind of free TCS. Returns Q2Q_OK or a Q2Q_* error; never touches a busy TCS.
#define CE0_ADDR   0x50078UL
#define CE0_DATA   ((1UL << 30) | (1UL << 29) | 1UL)

STATIC
UINT32
VoteBcmOnce (
  IN  UINT32  Addr,
  IN  UINT32  Data,
  OUT UINT32  *TcsUsed,
  OUT UINT32  *CmdStatus
  )
{
  UINTN   Index;
  UINTN   Tcs;
  UINT32  Polls;
  UINT32  IrqEnable;
  UINT32  IrqStatus;
  UINT32  Result;

  *TcsUsed   = 0xFF;
  *CmdStatus = 0;
  IrqEnable  = MmioRead32 (TCS_BASE + IRQ_ENABLE);
  IrqStatus  = MmioRead32 (TCS_BASE + IRQ_STATUS);
  Tcs        = 0xFF;
  for (Index = 0; Index < EXPECTED_TCS; Index++) {
    UINTN  Candidate = (Index < 2) ? Index : (EXPECTED_TCS + 1 - Index);

    if ((MmioRead32 (TCS_REG (Candidate, TCS_STATUS)) != 0) && (MmioRead32 (TCS_REG (Candidate, TCS_CONTROL)) == 0) &&
        (MmioRead32 (TCS_REG (Candidate, TCS_CMD_ENABLE)) == 0) && ((IrqEnable & (1U << Candidate)) == 0) &&
        ((IrqStatus & (1U << Candidate)) == 0))
    {
      Tcs = Candidate;
      break;
    }
  }

  if (Tcs == 0xFF) {
    return Q2Q_NO_FREE_TCS;
  }

  *TcsUsed = (UINT32)Tcs;
  MmioWrite32 (TCS_REG (Tcs, TCS_CMD_ENABLE), 0);
  MmioWrite32 (CMD_REG (Tcs, CMD_MSGID), MSGID_VALUE);
  MmioWrite32 (CMD_REG (Tcs, CMD_ADDR), Addr);
  MmioWrite32 (CMD_REG (Tcs, CMD_DATA), Data);
  MmioWrite32 (TCS_REG (Tcs, TCS_WAIT_FOR_CMPL), BIT0);
  MmioWrite32 (TCS_REG (Tcs, TCS_CMD_ENABLE), BIT0);
  SetTrigger (Tcs, TRUE);
  Result = Q2Q_TIMEOUT;
  for (Polls = 0; Polls < 2000; Polls++) {
    gBS->Stall (10);
    if (((MmioRead32 (CMD_REG (Tcs, CMD_STATUS)) & CMD_STATUS_COMPL) != 0) && (MmioRead32 (TCS_REG (Tcs, TCS_STATUS)) != 0)) {
      Result = Q2Q_OK;
      break;
    }
  }

  *CmdStatus = MmioRead32 (CMD_REG (Tcs, CMD_STATUS));
  if ((Result == Q2Q_OK) && ((*CmdStatus & CMD_STATUS_ISSUED) == 0)) {
    Result = Q2Q_NOT_COMPLETED;
  }

  if (Result == Q2Q_OK) {
    SetTrigger (Tcs, FALSE);
    MmioWrite32 (TCS_REG (Tcs, TCS_CMD_ENABLE), 0);
    MmioWrite32 (TCS_REG (Tcs, TCS_WAIT_FOR_CMPL), 0);
    if ((MmioRead32 (TCS_BASE + IRQ_STATUS) & (1U << Tcs)) != 0) {
      MmioWrite32 (TCS_BASE + IRQ_CLEAR, 1U << Tcs);
    }
  }

  return Result;
}
#endif

STATIC
EFI_STATUS
ReadWhole (
  IN  EFI_FILE_PROTOCOL  *Root,
  IN  CHAR16             *Name,
  IN  VOID               *Buffer,
  IN  UINTN              Max,
  OUT UINTN              *Size
  )
{
  EFI_FILE_PROTOCOL  *File;
  EFI_STATUS         Status;

  Status = Root->Open (Root, &File, Name, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  *Size  = Max;
  Status = File->Read (File, Size, Buffer);
  File->Close (File);
  if (!EFI_ERROR (Status) && (*Size >= Max)) {
    Status = EFI_BUFFER_TOO_SMALL;                  // the files are far smaller than the buffers
  }

  return Status;
}

STATIC
EFI_STATUS
Sip (
  IN  QCOM_SCM_PROTOCOL  *Scm,
  IN  UINT32             SmcId,
  IN  UINT32             ParamId,
  IN  UINT64             P0,
  IN  UINT64             P1,
  IN  UINT64             P2,
  OUT UINT32             *R0,
  OUT UINT32             *R1
  )
{
  UINT64      Parameters[SCM_MAX_NUM_PARAMETERS];
  UINT64      Results[SCM_MAX_NUM_RESULTS];
  EFI_STATUS  Status;

  ZeroMem (Parameters, sizeof (Parameters));
  ZeroMem (Results, sizeof (Results));
  Parameters[0] = P0;
  Parameters[1] = P1;
  Parameters[2] = P2;
  Status        = Scm->ScmSipSysCall (Scm, SmcId, ParamId, Parameters, Results);
  *R0           = (UINT32)Results[0];
  *R1           = (UINT32)Results[1];
  return Status;
}

STATIC
VOID
OwnScmLoad (
  IN OUT Q2Q_IPA_VOTE_RESULT              *R,
  IN     EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs
  )
{
  QCOM_SCM_PROTOCOL     *Scm;
  EFI_FILE_PROTOCOL     *Root;
  EFI_PHYSICAL_ADDRESS  MdtPa;
  UINT8                 *Mdt;
  UINT8                 *Seg;
  UINTN                 MdtSize;
  UINTN                 SegSize;
  UINT32                PhOff;
  UINT16                PhNum;
  UINT32                *Ph;
  UINT32                PhCopy[16 * 8];     // ipa23: program headers kept outside the metadata buffer handed to TZ
  UINT32                Index;
  UINT32                MinAddr;
  UINT32                MaxAddr;
  CHAR16                Name[24];
  EFI_STATUS            Status;
  BOOLEAN               InitDone;

  R->OwnStage = 1;
  Root        = NULL;
  Mdt         = NULL;
  Seg         = NULL;
  InitDone    = FALSE;
  Status      = gBS->LocateProtocol (&gQcomScmProtocolGuid, NULL, (VOID **)&Scm);
  R->ScmLocate = (UINT32)Status;
  if (EFI_ERROR (Status) || (Scm == NULL)) {
    return;
  }

  R->OwnStage = 2;
  if ((Fs == NULL) || EFI_ERROR (Fs->OpenVolume (Fs, &Root))) {
    return;
  }

  MdtPa  = 0xFFFFFFFFUL;
  Status = gBS->AllocatePages (AllocateMaxAddress, EfiBootServicesData, EFI_SIZE_TO_PAGES (MDT_MAX), &MdtPa);
  if (EFI_ERROR (Status)) {
    goto Out;
  }

  Mdt    = (UINT8 *)(UINTN)MdtPa;
  Status = gBS->AllocatePool (EfiBootServicesData, SEG_MAX, (VOID **)&Seg);
  if (EFI_ERROR (Status)) {
    Seg = NULL;
    goto Out;
  }

  // Metadata = ipa_fws.mdt as shipped (ELF header + phdrs + hash segment), exactly what qcom_mdt_read_metadata sends.
  R->OwnStage   = 3;
  ZeroMem (Mdt, MDT_MAX);
  Status        = ReadWhole (Root, L"\\image\\ipa_fws.mdt", Mdt, MDT_MAX, &MdtSize);
  R->FileStatus = (UINT32)Status;
  R->MdtSize    = (UINT32)MdtSize;
  if (EFI_ERROR (Status) || (MdtSize < 52) || (*(UINT32 *)Mdt != 0x464C457FU) || (Mdt[4] != 1)) {
    goto Out;
  }

  PhOff = *(UINT32 *)(Mdt + 28);
  PhNum = *(UINT16 *)(Mdt + 44);
  if ((*(UINT16 *)(Mdt + 42) != 32) || (PhNum == 0) || (PhNum > 16) || ((UINTN)PhOff + PhNum * 32 > MdtSize)) {
    R->FileStatus = 0xE1;
    goto Out;
  }

  // ipa23: ipa22 got INIT 0 and MEM_SETUP 0 but Copied = 0 and AUTH DEVICE_ERROR: the copy loop re-read the phdrs from
  // the metadata buffer AFTER PAS_INIT, when TZ owns/clears it. Keep a private copy taken before any SCM call.
  CopyMem (PhCopy, Mdt + PhOff, (UINTN)PhNum * 32);
  MinAddr = 0xFFFFFFFFU;
  MaxAddr = 0;
  for (Index = 0; Index < PhNum; Index++) {
    Ph = &PhCopy[Index * 8];                      // type, offset, vaddr, paddr, filesz, memsz, flags, align
    if ((Ph[0] == 1) && (Ph[5] != 0) && ((Ph[6] & (7U << 24)) != (2U << 24))) {
      if (Ph[3] < MinAddr) {
        MinAddr = Ph[3];
      }

      if (Ph[3] + Ph[5] > MaxAddr) {
        MaxAddr = Ph[3] + Ph[5];
      }
    }
  }

  if ((MinAddr > MaxAddr) || (MaxAddr - MinAddr > IPA_REGION_SIZE)) {
    R->FileStatus = 0xE2;
    goto Out;
  }

  CleanToPoc (Mdt, MdtSize);

#ifdef Q2Q_CE_VOTE
  {
    EFI_TPL  T;

    T            = gBS->RaiseTPL (TPL_NOTIFY);
    R->CeResult  = VoteBcmOnce (CE0_ADDR, CE0_DATA, &R->CeTcs, &R->CeCmdStatus);
    gBS->RestoreTPL (T);
    gBS->Stall (1000);
  }
#endif

#ifdef Q2Q_PAS_CONTROL
  // ipa19e control: the same INIT call for the modem (PAS 4), whose Samsung image TZ accepted through qcpil in Windows
  // (pas1, mdm7). Metadata \image\q2qmdm.mdt = phdr0 + hash segment of qcmpss8350.mbn (79f8285f). INIT then SHUTDOWN only:
  // no MEM_SETUP, no copy, no auth, so the modem never runs. Tells whether this UEFI INIT call works at all.
  {
    EFI_PHYSICAL_ADDRESS  CtlPa;
    UINTN                 CtlSize;

    CtlPa = 0xFFFFFFFFUL;
    if (!EFI_ERROR (gBS->AllocatePages (AllocateMaxAddress, EfiBootServicesData, EFI_SIZE_TO_PAGES (MDT_MAX), &CtlPa))) {
      ZeroMem ((VOID *)(UINTN)CtlPa, MDT_MAX);
      R->CtlFile = (UINT32)ReadWhole (Root, L"\\image\\q2qmdm.mdt", (VOID *)(UINTN)CtlPa, MDT_MAX, &CtlSize);
      R->CtlSize = (UINT32)CtlSize;
      if ((R->CtlFile == 0) && (CtlSize == 8788)) {
        CleanToPoc ((VOID *)(UINTN)CtlPa, CtlSize);
        R->CtlInitStatus = (UINT32)Sip (Scm, SMC_PAS_INIT, 0x82, 4, CtlPa, 0, &R->CtlInit0, &R->CtlInit1);
        if (R->CtlInitStatus == 0) {             // ipa19f: EFI status only (ipa19e: a good INIT returns Results[0] = 1)
          R->CtlShutStatus = (UINT32)Sip (Scm, SMC_PAS_SHUTDOWN, 0x1, 4, 0, 0, &R->CtlShut0, &R->CtlShut1);
        }
      }

      gBS->FreePages (CtlPa, EFI_SIZE_TO_PAGES (MDT_MAX));
    }

    Publish (R);
  }
#endif

  R->OwnStage = 4;
  R->SupStatus = (UINT32)Sip (Scm, SMC_PAS_SUPPORTED, 0x1, PAS_ID_IPA, 0, 0, &R->Sup0, &R->Sup1);
  R->OwnStage = 5;
  Publish (R);
#ifdef Q2Q_PRE_SHUTDOWN
  // ipa19f: PAS_SHUTDOWN(15) right before PAS_INIT(15), in case TZ holds PAS 15 in a state that refuses a new INIT.
  R->PreShutStatus = (UINT32)Sip (Scm, SMC_PAS_SHUTDOWN, 0x1, PAS_ID_IPA, 0, 0, &R->PreShut0, &R->PreShut1);
#endif
  R->InitStatus = (UINT32)Sip (Scm, SMC_PAS_INIT, 0x82, PAS_ID_IPA, MdtPa, 0, &R->Init0, &R->Init1);
  R->OwnStage   = 6;
  if (R->InitStatus != 0) {
    goto Out;
  }

  InitDone     = TRUE;
  R->MemStatus = (UINT32)Sip (Scm, SMC_PAS_MEM_SETUP, 0x3, PAS_ID_IPA, IPA_REGION_BASE, IPA_REGION_SIZE, &R->Mem0, &R->Mem1);
  R->OwnStage  = 7;
  if (R->MemStatus != 0) {
    goto Out;
  }

  // Segments: ipa_fws.bNN for every loadable non-hash phdr NN, at region + (paddr - lowest paddr), tail zeroed.
  for (Index = 0; Index < PhNum; Index++) {
    Ph = &PhCopy[Index * 8];
    if ((Ph[0] != 1) || (Ph[5] == 0) || ((Ph[6] & (7U << 24)) == (2U << 24))) {
      continue;
    }

    Name[0] = 0;
    CopyMem (Name, L"\\image\\ipa_fws.b00", sizeof (L"\\image\\ipa_fws.b00"));
    Name[16] = (CHAR16)(L'0' + (Index / 10));
    Name[17] = (CHAR16)(L'0' + (Index % 10));
    SegSize  = 0;
    if (Ph[4] != 0) {
      Status = ReadWhole (Root, Name, Seg, SEG_MAX, &SegSize);
      if (EFI_ERROR (Status) || (SegSize != Ph[4]) || (Ph[4] > Ph[5])) {
        R->FileStatus = 0xE3 | (Index << 8);
        goto Out;
      }
    }

    CopyMem ((VOID *)(UINTN)(IPA_REGION_BASE + (Ph[3] - MinAddr)), Seg, Ph[4]);
    if (Ph[5] > Ph[4]) {
      ZeroMem ((VOID *)(UINTN)(IPA_REGION_BASE + (Ph[3] - MinAddr) + Ph[4]), Ph[5] - Ph[4]);
    }

    R->Copied += Ph[5];
  }

  __asm__ __volatile__ ("dsb sy" : : : "memory");
  R->OwnStage   = 8;
  Publish (R);
  R->AuthStatus = (UINT32)Sip (Scm, SMC_PAS_AUTH, 0x1, PAS_ID_IPA, 0, 0, &R->Auth0, &R->Auth1);
  R->OwnStage   = 9;
  if (R->AuthStatus == 0) {
    InitDone = FALSE;                                // loaded: nothing to undo
  }

Out:
  if (InitDone) {
    R->ShutStatus = (UINT32)Sip (Scm, SMC_PAS_SHUTDOWN, 0x1, PAS_ID_IPA, 0, 0, &R->Shut0, &R->Shut1);
  }

  if (Seg != NULL) {
    gBS->FreePool (Seg);
  }

  if (Mdt != NULL) {
    gBS->FreePages (MdtPa, EFI_SIZE_TO_PAGES (MDT_MAX));
  }

  if (Root != NULL) {
    Root->Close (Root);
  }
}
#endif

STATIC
VOID
PilAttempt (
  IN OUT Q2Q_IPA_VOTE_RESULT  *R
  )
{
  Q2Q_PIL_PROTOCOL  *Pil;
  EFI_STATUS        Status;

  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *MarkerFs;

  MarkerFs = NULL;
  if (!ConsumeMarker (R, &MarkerFs)) {
    return;
  }

#ifdef Q2Q_OWN_SCM_LOAD
  // ipa19c: PILDxe returned EFI_LOAD_ERROR (ipa19b) and keeps its reason internal. Same load, own steps through the
  // UEFI SCM protocol, so every TZ result is kept: IS_SUPPORTED, INIT, MEM_SETUP, segment copy, AUTH (SHUTDOWN on failure).
  Pil    = NULL;
  Status = EFI_SUCCESS;
  (VOID)Pil;
  (VOID)Status;
  (VOID)&mPilGuid;
  OwnScmLoad (R, MarkerFs);
  return;
#else
  Pil             = NULL;
  Status          = gBS->LocateProtocol (&mPilGuid, NULL, (VOID **)&Pil);
  R->LocateStatus = (UINT32)Status;
  if (EFI_ERROR (Status) || (Pil == NULL) || (Pil->ProcessPilImage == NULL)) {
    R->PilStage = 6;
    return;
  }

  R->PilRevision = (UINT32)Pil->Revision;
  R->PilStage    = 4;
  Publish (R);                                     // on record before the load: a hang leaves stage 4 (volatile: lost on reset)
  Status           = Pil->ProcessPilImage (L"IPA");
  R->PilStatusLow  = (UINT32)Status;
  R->PilStatusHigh = (UINT32)(((UINT64)Status) >> 32);
  R->PilStage      = 5;
#endif
}

STATIC
VOID
EFIAPI
Q2qIpaVoteReadyToBoot (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  Q2Q_IPA_VOTE_RESULT  R;
  EFI_TPL              OldTpl;
  UINTN                Index;
  UINTN                Tcs;
  UINT32               Sts;

  gBS->CloseEvent (Event);
  ZeroMem (&R, sizeof (R));
  R.Version = 7;
  R.Result  = Q2Q_NOT_RUN;
  R.Tcs     = 0xFF;
  R.Addr    = IP0_ADDR;
  R.Data    = IP0_DATA;

  OldTpl = gBS->RaiseTPL (TPL_NOTIFY);

  R.DrvId  = MmioRead32 (DRV2_BASE + RSC_DRV_ID);
  R.Config = MmioRead32 (DRV2_BASE + DRV_PRNT_CHLD_CONFIG);
  R.NumTcs = (R.Config >> (6 * 2)) & 0x3F;     // DRV_NUM_TCS_MASK << (DRV_NUM_TCS_SHIFT * drv_id)
  R.Ncpt   = (R.Config >> 27) & 0x1F;          // DRV_NCPT_MASK << DRV_NCPT_SHIFT
  if (((R.DrvId >> 16) & 0xFF) != 2) {
    R.Result = Q2Q_BAD_VERSION;
    goto Done;
  }

  if ((R.NumTcs != EXPECTED_TCS) || (R.Ncpt == 0)) {
    R.Result = Q2Q_BAD_CONFIG;
    goto Done;
  }

  R.IrqEnable       = MmioRead32 (TCS_BASE + IRQ_ENABLE);
  R.IrqStatusBefore = MmioRead32 (TCS_BASE + IRQ_STATUS);
  for (Index = 0; Index < EXPECTED_TCS; Index++) {
    R.Control[Index]   = MmioRead32 (TCS_REG (Index, TCS_CONTROL));
    R.Status[Index]    = MmioRead32 (TCS_REG (Index, TCS_STATUS));
    R.CmdEnable[Index] = MmioRead32 (TCS_REG (Index, TCS_CMD_ENABLE));
    R.Cmd0Addr[Index]  = MmioRead32 (CMD_REG (Index, CMD_ADDR));
    R.Cmd0Data[Index]  = MmioRead32 (CMD_REG (Index, CMD_DATA));
  }

  // First idle, unconfigured TCS with its IRQ disabled; active TCS (0, 1) first, then the wake ones from the end.
  Tcs = 0xFF;
  for (Index = 0; Index < EXPECTED_TCS; Index++) {
    UINTN  Candidate = (Index < 2) ? Index : (EXPECTED_TCS + 1 - Index);

    if ((R.Status[Candidate] != 0) && (R.Control[Candidate] == 0) && (R.CmdEnable[Candidate] == 0) &&
        ((R.IrqEnable & (1U << Candidate)) == 0) && ((R.IrqStatusBefore & (1U << Candidate)) == 0))
    {
      Tcs = Candidate;
      break;
    }
  }

  if (Tcs == 0xFF) {
    R.Result = Q2Q_NO_FREE_TCS;
    goto Done;
  }

  R.Tcs = (UINT32)Tcs;

  // Linux __tcs_buffer_write() for one command with wait_for_compl, then __tcs_set_trigger(true).
  MmioWrite32 (TCS_REG (Tcs, TCS_CMD_ENABLE), 0);
  MmioWrite32 (CMD_REG (Tcs, CMD_MSGID), MSGID_VALUE);
  MmioWrite32 (CMD_REG (Tcs, CMD_ADDR), IP0_ADDR);
  MmioWrite32 (CMD_REG (Tcs, CMD_DATA), IP0_DATA);
  MmioWrite32 (TCS_REG (Tcs, TCS_WAIT_FOR_CMPL), BIT0);
  MmioWrite32 (TCS_REG (Tcs, TCS_CMD_ENABLE), BIT0);
  SetTrigger (Tcs, TRUE);

  R.Result = Q2Q_TIMEOUT;
  for (R.Polls = 0; R.Polls < 2000; R.Polls++) {      // 20 ms
    gBS->Stall (10);
    Sts = MmioRead32 (CMD_REG (Tcs, CMD_STATUS));
    if (((Sts & CMD_STATUS_COMPL) != 0) && (MmioRead32 (TCS_REG (Tcs, TCS_STATUS)) != 0)) {
      R.Result = Q2Q_OK;
      break;
    }
  }

  R.CmdStatusAfter = MmioRead32 (CMD_REG (Tcs, CMD_STATUS));
  R.TcsStatusAfter = MmioRead32 (TCS_REG (Tcs, TCS_STATUS));
  R.IrqStatusAfter = MmioRead32 (TCS_BASE + IRQ_STATUS);
  if ((R.Result == Q2Q_OK) && ((R.CmdStatusAfter & CMD_STATUS_ISSUED) == 0)) {
    R.Result = Q2Q_NOT_COMPLETED;
  }

  // Linux tcs_tx_done(): leave the TCS as found (trigger and AMC mode off, no command enabled, IRQ status cleared).
  if (R.Result == Q2Q_OK) {
    SetTrigger (Tcs, FALSE);
    MmioWrite32 (TCS_REG (Tcs, TCS_CMD_ENABLE), 0);
    MmioWrite32 (TCS_REG (Tcs, TCS_WAIT_FOR_CMPL), 0);
    if ((R.IrqStatusAfter & (1U << Tcs)) != 0) {
      MmioWrite32 (TCS_BASE + IRQ_CLEAR, 1U << Tcs);
    }
  }

  R.ControlAfterCleanup   = MmioRead32 (TCS_REG (Tcs, TCS_CONTROL));
  R.CmdEnableAfterCleanup = MmioRead32 (TCS_REG (Tcs, TCS_CMD_ENABLE));

Done:
  gBS->RestoreTPL (OldTpl);
  Publish (&R);
  if (R.Result == Q2Q_OK) {
    // The firmware load writes GSI/IPA memories through TZ: only with the IP0 clock vote in place.
    PilAttempt (&R);
    Publish (&R);
  }
}

EFI_STATUS
EFIAPI
Q2qIpaVoteEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  Q2Q_IPA_VOTE_RESULT  R;

  ZeroMem (&R, sizeof (R));
  R.Version = 7;
  R.Result  = Q2Q_NOT_RUN;
  R.Tcs     = 0xFF;
  Publish (&R);
  return gBS->CreateEventEx (
                EVT_NOTIFY_SIGNAL,
                TPL_CALLBACK,
                Q2qIpaVoteReadyToBoot,
                NULL,
                &mReadyToBootGuid,
                &mEvent
                );
}
