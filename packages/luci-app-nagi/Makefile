# SPDX-License-Identifier: MPL-2.0
include $(TOPDIR)/rules.mk

PKG_VERSION:=0.2.0
PKG_RELEASE:=11
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=MPL-2.0

LUCI_TITLE:=LuCI for Nagi
LUCI_DEPENDS:=+luci-base +nagi
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk
