# Dedicated accelerator direction

COLDSTEEL has a separate FPGA/ASIC engineering workstream. Its reference architecture combines an Ibex RV32IMC control processor, a UFN datapath, a masked datapath prototype, and firmware interfaces for boot, updates, recovery and protected services.

The intended host connection is PCI Express. PCIe integration, clocks and physical timing, board integration, trusted nonvolatile state and entropy delivery still require target-specific work. The current work does not constitute a finished accelerator card, a fabrication-ready chip, a physically qualified masking implementation or a FIPS-validated module.

The initial concept software tree contains this overview rather than the many historical hardware and firmware milestones. The detailed source snapshots remain local engineering assets until their dependency, license, build, generated-image and metadata review is complete. Any later hardware source asset should carry one clear baseline and honest reproduction instructions.

The current CPU/OpenCL backends are separate software implementations. Their functional results and throughput measurements do not establish the behavior or physical protection of the proposed dedicated hardware.
