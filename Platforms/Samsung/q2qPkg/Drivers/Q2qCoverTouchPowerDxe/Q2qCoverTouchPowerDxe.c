/** @file
  q2q (Galaxy Z Fold3, SM-F926B) cover touch power, 2026-11-17.

  The cover touch controller (STM fts9cu59, I2C SE17 0x49) is powered by the Samsung "sub" S2MPB02 PMIC:
    tsp_io_ldo   = s2mpb02_sub-l8   1.8 V  (control register 0x25)
    tsp_avdd_ldo = s2mpb02_sub-l14  2.8 V  (control register 0x2B)
  (live DT: i2c@88c000/touchscreen@49 tsp_io_ldo-supply / tsp_avdd_ldo-supply). The sub PMIC sits at 0x59 on a
  bit-banged bus, i2c-gpio SDA = gpio76, SCL = gpio77 (bias disabled, external pull-ups, 2 mA). Nothing enables
  these LDOs for Windows (TWRP's kernel even disables sub-l8 in its late regulator cleanup), so the controller does not
  answer (Windows: STATUS_IO_TIMEOUT on the chip-id read, ct11).

  This driver only sets the enable bit (BIT7) of those two LDO control registers, read-modify-write, after checking
  the chip (BST_CTRL2 0x1D == 0x90) and that the voltage fields already hold exactly 1.8 V (0x30) and 2.8 V (0x58)
  (values read back in TWRP: i2cdump 32 0x59; 0.6 V + 25 mV steps, consistent with every other sub LDO the kernel
  reports). Any mismatch or I2C error: no write. The result is published as the volatile variable
  Q2qCoverTouchPower (BS|RT) for the Windows-side check.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>

#define TLMM_BASE        0x0F100000
#define TLMM_CFG(Pin)    (TLMM_BASE + 0x1000 * (Pin))
#define TLMM_IO(Pin)     (TLMM_CFG (Pin) + 4)
#define TLMM_CFG_OE      BIT9
#define TLMM_IO_IN       BIT0

#define SDA_PIN          76
#define SCL_PIN          77
#define SUB_PMIC_ADDR    0x59
#define HALF_PERIOD_US   5

#define REG_BST_CTRL2    0x1D
#define REG_L8CTRL       0x25
#define REG_L14CTRL      0x2B
#define LDO_ENABLE       BIT7

STATIC EFI_GUID  mQ2qVarGuid = { 0x6a3c1f4e, 0x2b7d, 0x4c51, { 0x9e, 0x0a, 0x51, 0x7f, 0x3d, 0x22, 0xc8, 0x14 } };

#pragma pack(1)
typedef struct {
  UINT32  Version;
  UINT32  Result;      // 0 = enabled (or already on), others: see Q2Q_* below
  UINT8   Id;          // BST_CTRL2
  UINT8   L8Before;
  UINT8   L14Before;
  UINT8   L8After;
  UINT8   L14After;
  UINT8   Step;        // last I2C step reached
} Q2Q_COVER_POWER_RESULT;
#pragma pack()

#define Q2Q_OK               0
#define Q2Q_BUS_STUCK        1
#define Q2Q_NACK             2
#define Q2Q_WRONG_CHIP       3
#define Q2Q_WRONG_VOLTAGE    4
#define Q2Q_READBACK         5

STATIC UINT32  mCfgSda;
STATIC UINT32  mCfgScl;

STATIC
VOID
Line (
  IN UINTN    Pin,
  IN BOOLEAN  High
  )
{
  // Open drain: high = released (input, external pull-up), low = output driving 0.
  if (High) {
    MmioWrite32 (TLMM_CFG (Pin), 0);
  } else {
    MmioWrite32 (TLMM_IO (Pin), 0);
    MmioWrite32 (TLMM_CFG (Pin), TLMM_CFG_OE);
  }
}

STATIC
BOOLEAN
Get (
  IN UINTN  Pin
  )
{
  return (MmioRead32 (TLMM_IO (Pin)) & TLMM_IO_IN) != 0;
}

STATIC
BOOLEAN
SclHigh (
  VOID
  )
{
  UINTN  Wait;

  Line (SCL_PIN, TRUE);
  for (Wait = 0; Wait < 1000 && !Get (SCL_PIN); Wait++) {
    MicroSecondDelay (1);       // clock stretching, bounded to ~1 ms
  }

  MicroSecondDelay (HALF_PERIOD_US);
  return Get (SCL_PIN);
}

STATIC
VOID
Start (
  VOID
  )
{
  Line (SDA_PIN, TRUE);
  SclHigh ();
  Line (SDA_PIN, FALSE);
  MicroSecondDelay (HALF_PERIOD_US);
  Line (SCL_PIN, FALSE);
  MicroSecondDelay (HALF_PERIOD_US);
}

STATIC
VOID
Stop (
  VOID
  )
{
  Line (SDA_PIN, FALSE);
  MicroSecondDelay (HALF_PERIOD_US);
  SclHigh ();
  Line (SDA_PIN, TRUE);
  MicroSecondDelay (HALF_PERIOD_US);
}

STATIC
BOOLEAN
WriteByte (
  IN UINT8  Value
  )
{
  INTN     Bit;
  BOOLEAN  Ack;

  for (Bit = 7; Bit >= 0; Bit--) {
    Line (SDA_PIN, ((Value >> Bit) & 1) != 0);
    MicroSecondDelay (HALF_PERIOD_US);
    SclHigh ();
    Line (SCL_PIN, FALSE);
  }

  Line (SDA_PIN, TRUE);
  MicroSecondDelay (HALF_PERIOD_US);
  SclHigh ();
  Ack = !Get (SDA_PIN);
  Line (SCL_PIN, FALSE);
  MicroSecondDelay (HALF_PERIOD_US);
  return Ack;
}

STATIC
UINT8
ReadByteNack (
  VOID
  )
{
  INTN   Bit;
  UINT8  Value = 0;

  Line (SDA_PIN, TRUE);
  for (Bit = 7; Bit >= 0; Bit--) {
    MicroSecondDelay (HALF_PERIOD_US);
    SclHigh ();
    Value = (UINT8)((Value << 1) | (Get (SDA_PIN) ? 1 : 0));
    Line (SCL_PIN, FALSE);
  }

  // NACK: leave SDA released for the ninth clock
  MicroSecondDelay (HALF_PERIOD_US);
  SclHigh ();
  Line (SCL_PIN, FALSE);
  MicroSecondDelay (HALF_PERIOD_US);
  return Value;
}

STATIC
BOOLEAN
ReadRegAt (
  IN  UINT8  Addr,
  IN  UINT8  Reg,
  OUT UINT8  *Value
  )
{
  Start ();
  if (!WriteByte (Addr << 1) || !WriteByte (Reg)) {
    Stop ();
    return FALSE;
  }

  Start ();                     // repeated start
  if (!WriteByte ((Addr << 1) | 1)) {
    Stop ();
    return FALSE;
  }

  *Value = ReadByteNack ();
  Stop ();
  return TRUE;
}

STATIC
BOOLEAN
ReadReg (
  IN  UINT8  Reg,
  OUT UINT8  *Value
  )
{
  return ReadRegAt (SUB_PMIC_ADDR, Reg, Value);
}

//
// Read-only snapshot of the s2dos05 (0x60, same bit-banged bus) that powers the INNER panel and touch
// (s2dos05-l2/l3 = inner tsp_io/tsp_avdd): ct12/ct13 lost the inner touch with this driver present.
//
#define DOS_ADDR   0x60
#define DOS_REGS   32
#pragma pack(1)
typedef struct {
  UINT32  Version;
  UINT32  OkMask;      // BIT0 before read complete, BIT1 after read complete
  UINT8   Before[DOS_REGS];
  UINT8   After[DOS_REGS];
} Q2Q_DOS_SNAPSHOT;
#pragma pack()

STATIC
BOOLEAN
DosSnapshot (
  OUT UINT8  *Regs
  )
{
  UINT8  Reg;

  for (Reg = 0; Reg < DOS_REGS; Reg++) {
    if (!ReadRegAt (DOS_ADDR, Reg, &Regs[Reg])) {
      return FALSE;
    }
  }

  return TRUE;
}

STATIC
BOOLEAN
WriteReg (
  IN UINT8  Reg,
  IN UINT8  Value
  )
{
  BOOLEAN  Ok;

  Start ();
  Ok = WriteByte (SUB_PMIC_ADDR << 1) && WriteByte (Reg) && WriteByte (Value);
  Stop ();
  return Ok;
}

STATIC
BOOLEAN
BusIdle (
  VOID
  )
{
  UINTN  Clock;

  Line (SDA_PIN, TRUE);
  Line (SCL_PIN, TRUE);
  MicroSecondDelay (HALF_PERIOD_US * 4);
  for (Clock = 0; Clock < 9 && !Get (SDA_PIN); Clock++) {
    Line (SCL_PIN, FALSE);      // bus recovery: clock out a stuck slave
    MicroSecondDelay (HALF_PERIOD_US);
    SclHigh ();
  }

  Stop ();
  return Get (SDA_PIN) && Get (SCL_PIN);
}

STATIC
UINT32
PowerOn (
  OUT Q2Q_COVER_POWER_RESULT  *R
  )
{
  R->Step = 1;
  if (!BusIdle ()) {
    return Q2Q_BUS_STUCK;
  }

  R->Step = 2;
  if (!ReadReg (REG_BST_CTRL2, &R->Id) || !ReadReg (REG_L8CTRL, &R->L8Before) || !ReadReg (REG_L14CTRL, &R->L14Before)) {
    return Q2Q_NACK;
  }

  if (R->Id != 0x90) {
    return Q2Q_WRONG_CHIP;
  }

  if ((R->L8Before & ~LDO_ENABLE) != 0x30 || (R->L14Before & ~LDO_ENABLE) != 0x58) {
    return Q2Q_WRONG_VOLTAGE;
  }

  R->Step = 3;
  if (!(R->L8Before & LDO_ENABLE)) {
    if (!WriteReg (REG_L8CTRL, (UINT8)(R->L8Before | LDO_ENABLE))) {
      return Q2Q_NACK;
    }

    MicroSecondDelay (2000);
  }

  R->Step = 4;
  if (!(R->L14Before & LDO_ENABLE)) {
    if (!WriteReg (REG_L14CTRL, (UINT8)(R->L14Before | LDO_ENABLE))) {
      return Q2Q_NACK;
    }

    MicroSecondDelay (10000);
  }

  R->Step = 5;
  if (!ReadReg (REG_L8CTRL, &R->L8After) || !ReadReg (REG_L14CTRL, &R->L14After)) {
    return Q2Q_NACK;
  }

  return (R->L8After == (R->L8Before | LDO_ENABLE) && R->L14After == (R->L14Before | LDO_ENABLE)) ? Q2Q_OK : Q2Q_READBACK;
}

EFI_STATUS
EFIAPI
Q2qCoverTouchPowerEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  Q2Q_COVER_POWER_RESULT  Result = { 1, 0xFFFFFFFF, 0, 0, 0, 0, 0, 0 };
  Q2Q_DOS_SNAPSHOT        Dos;

  mCfgSda = MmioRead32 (TLMM_CFG (SDA_PIN));
  mCfgScl = MmioRead32 (TLMM_CFG (SCL_PIN));

  SetMem (&Dos, sizeof (Dos), 0);
  Dos.Version = 1;
  if (BusIdle () && DosSnapshot (Dos.Before)) {
    Dos.OkMask |= BIT0;
  }

  Result.Result = PowerOn (&Result);

  if (DosSnapshot (Dos.After)) {
    Dos.OkMask |= BIT1;
  }

  // Leave both lines released (bus idle), then restore the original pad configuration.
  Line (SDA_PIN, TRUE);
  Line (SCL_PIN, TRUE);
  MmioWrite32 (TLMM_CFG (SDA_PIN), mCfgSda & ~TLMM_CFG_OE);
  MmioWrite32 (TLMM_CFG (SCL_PIN), mCfgScl & ~TLMM_CFG_OE);

  gRT->SetVariable (
         L"Q2qCoverTouchPower",
         &mQ2qVarGuid,
         EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
         sizeof (Result),
         &Result
         );

  gRT->SetVariable (
         L"Q2qInnerPmicRegs",
         &mQ2qVarGuid,
         EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
         sizeof (Dos),
         &Dos
         );

  return EFI_SUCCESS;
}
