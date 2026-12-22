# SPDX-License-Identifier: MPL-2.0
include $(TOPDIR)/rules.mk

PKG_NAME:=nagi-rules
PKG_VERSION:=0.3.1
PKG_RELEASE:=1
PKG_LICENSE:=MPL-2.0 MIT GPL-3.0-only LGPL-2.1-only

include $(INCLUDE_DIR)/package.mk

define Package/nagi-rules
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Nagi offline rules and source notices
  PKGARCH:=all
endef

define Build/Compile
endef

define Package/nagi-rules/install
	$(INSTALL_DIR) $(1)/usr/share/nagi/rules $(1)/usr/share/nagi/rules/LICENSES
	$(INSTALL_DATA) ./data/china-ip.txt ./data/direct-list.txt ./data/proxy-list.txt ./data/block-list.txt ./data/manifest.json $(1)/usr/share/nagi/rules/
	$(INSTALL_DATA) ./data/license-china-ip.txt $(1)/usr/share/nagi/rules/LICENSES/china-ip.txt
	$(INSTALL_DATA) ./data/license-ruleset-geodata.txt $(1)/usr/share/nagi/rules/LICENSES/ruleset-geodata.txt
	$(INSTALL_DATA) ./data/license-gfwlist.txt $(1)/usr/share/nagi/rules/LICENSES/gfwlist.txt
	$(INSTALL_DATA) ./data/license-hagezi.txt $(1)/usr/share/nagi/rules/LICENSES/hagezi.txt
	if [ -d ./data/official ]; then \
		$(INSTALL_DIR) $(1)/usr/share/nagi/official-rules; \
		$(INSTALL_DATA) ./data/official/url ./data/official/rules.pub $(1)/usr/share/nagi/official-rules/; \
	fi
endef

$(eval $(call BuildPackage,nagi-rules))
