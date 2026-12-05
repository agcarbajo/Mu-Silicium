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

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/IoLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>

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
} Q2Q_IPA_VOTE_RESULT;
#pragma pack()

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
  R.Version = 1;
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
  R.Version = 1;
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
