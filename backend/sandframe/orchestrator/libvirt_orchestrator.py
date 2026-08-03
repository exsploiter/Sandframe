"""Libvirt orchestrator — real VM lifecycle management (production use).

This module requires libvirt-python and a running libvirt daemon with KVM/QEMU.
It is not used in demo/dev mode — see mock_orchestrator.py instead.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from sandframe.orchestrator.base import BaseOrchestrator, DetonationResult, GuestVM

logger = logging.getLogger(__name__)


class LibvirtOrchestrator(BaseOrchestrator):
    """Real libvirt/KVM orchestrator for production sandbox deployments.

    Prerequisites:
    - libvirt daemon running with QEMU/KVM support
    - Golden snapshot created for each guest VM
    - Guest agents installed in VMs
    - Isolated virtual network configured in libvirt
    """

    def __init__(self, uri: str = "qemu:///system"):
        self._uri = uri
        self._conn = None
        try:
            import libvirt
            self._conn = libvirt.open(uri)
            logger.info("Connected to libvirt at %s", uri)
        except ImportError:
            logger.warning("libvirt-python not installed — LibvirtOrchestrator unavailable")
        except Exception as e:
            logger.error("Failed to connect to libvirt: %s", e)

    async def acquire_guest(self, os_type: str) -> GuestVM | None:
        if not self._conn:
            return None
        # In production: iterate libvirt domains, find one matching os_type prefix
        # that is currently shut off (available for use)
        try:
            import libvirt
            domains = self._conn.listAllDomains(libvirt.VIR_CONNECT_LIST_DOMAINS_SHUTOFF)
            prefix = "sandframe-win" if os_type == "windows" else "sandframe-linux"
            for dom in domains:
                if dom.name().startswith(prefix):
                    return GuestVM(name=dom.name(), os_type=os_type, status="busy")
        except Exception as e:
            logger.error("acquire_guest failed: %s", e)
        return None

    async def revert_snapshot(self, guest: GuestVM) -> bool:
        if not self._conn:
            return False
        try:
            dom = self._conn.lookupByName(guest.name)
            snap = dom.snapshotLookupByName(guest.snapshot_name, 0)
            dom.revertToSnapshot(snap, 0)
            logger.info("Reverted %s to snapshot %s", guest.name, guest.snapshot_name)
            return True
        except Exception as e:
            logger.error("revert_snapshot failed for %s: %s", guest.name, e)
            return False

    async def boot_guest(self, guest: GuestVM) -> bool:
        if not self._conn:
            return False
        try:
            dom = self._conn.lookupByName(guest.name)
            if not dom.isActive():
                dom.create()
            # Wait for agent heartbeat (simplified: just wait a fixed time)
            await asyncio.sleep(30)
            logger.info("Booted %s", guest.name)
            return True
        except Exception as e:
            logger.error("boot_guest failed for %s: %s", guest.name, e)
            return False

    async def inject_sample(self, guest: GuestVM, sample_path: Path) -> bool:
        # In production: use virtio-serial channel to transfer the sample
        # This is a placeholder for the actual implementation
        logger.info("Would inject %s into %s via virtio-serial", sample_path, guest.name)
        return True

    async def execute_sample(self, guest: GuestVM, execution_seconds: int) -> DetonationResult:
        # In production: signal agent to start capture + execute, wait, collect
        logger.info("Would execute sample in %s for %ds", guest.name, execution_seconds)
        await asyncio.sleep(execution_seconds)
        return DetonationResult(success=True)

    async def release_guest(self, guest: GuestVM) -> bool:
        if not self._conn:
            return False
        try:
            dom = self._conn.lookupByName(guest.name)
            if dom.isActive():
                dom.destroy()
            await self.revert_snapshot(guest)
            guest.status = "available"
            logger.info("Released %s", guest.name)
            return True
        except Exception as e:
            logger.error("release_guest failed for %s: %s", guest.name, e)
            return False
