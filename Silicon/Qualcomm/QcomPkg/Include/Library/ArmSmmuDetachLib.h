#ifndef _ARM_SMMU_DETACH_LIB_H_
#define _ARM_SMMU_DETACH_LIB_H_

/**
  This Function Detaches all IOMMU Domains from the SMMU.

  @param[in] SkipStreams                   - The SIDs to be Skiped.
  @param[in] SkipStreamCount               - The Number of SIDs to be Skiped.
**/
VOID
ArmSmmuDetach (
  IN CONST UINT16 *SkipStreams,
  IN UINT8         SkipStreamCount
  );

typedef struct {
  UINT32 Magic, Version, Stage, Flags, Idr0, Idr1, NumSmr, NumCb;
  UINT32 ValidCount, Count, KeptCount, DroppedCount, TrackedCount, FreedCount, Reserved[2];
  UINT32 KeptBanks[4], FreedBanks[4];
  struct { UINT32 Index, Smr, S2cr, Keep; } Rows[96];
} Q2Q_SMMU_DETACH_DIAGNOSTIC;

typedef struct {
  UINT32 Magic, Version, Stage, Flags, Idr1, NumCb, Count, Reserved;
  struct { UINT32 Flags, Cbar, Fsr, Reserved; } Rows[128];
} Q2Q_SMMU_BANK_DIAGNOSTIC;


VOID
ArmSmmuPublishDetachDiagnostic (VOID);

#endif /* _ARM_SMMU_DETACH_LIB_H_ */
