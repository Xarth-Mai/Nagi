# SPDX-License-Identifier: MPL-2.0
include $(TOPDIR)/rules.mk

PKG_NAME:=nagi
PKG_VERSION:=0.2.0
PKG_RELEASE:=10
PKG_LICENSE:=MPL-2.0

include $(INCLUDE_DIR)/package.mk

define Package/nagi
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Nagi transparent routing control plane
  PKGARCH:=all
  DEPENDS:=+nagi-rules +dnsmasq-full +smartdns +firewall4 +kmod-nft-tproxy +ip-full +resolveip +curl +ca-bundle +flock +ucode +ucode-mod-fs +ucode-mod-socket +ucode-mod-uloop +ucode-mod-uci +ucode-mod-ubus +jsonfilter +usign
endef

define Package/nagi/conffiles
/etc/config/nagi
endef

# The firmware post-upgrade hook calls start, not restart.
define Package/nagi/preinst
#!/bin/sh
if [ "$$PKG_UPGRADE" = 1 ] && [ -z "$$IPKG_INSTROOT" ] &&
   [ "$$IPKG_NO_SCRIPT" != 1 ] && [ -x /etc/init.d/nagi ]; then
	/etc/init.d/nagi stop
fi
endef

define Build/Compile
endef

define Package/nagi/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults $(1)/usr/lib/nagi
	$(INSTALL_CONF) ./files/etc/config/nagi $(1)/etc/config/nagi
	$(INSTALL_BIN) ./files/etc/init.d/nagi $(1)/etc/init.d/nagi
	$(INSTALL_BIN) ./files/etc/uci-defaults/90-nagi-product $(1)/etc/uci-defaults/
	$(INSTALL_DATA) ./files/usr/lib/nagi/*.uc $(1)/usr/lib/nagi/
	$(INSTALL_BIN) ./files/usr/lib/nagi/*.sh $(1)/usr/lib/nagi/
endef

$(eval $(call BuildPackage,nagi))
