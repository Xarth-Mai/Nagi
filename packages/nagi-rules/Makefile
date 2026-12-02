# SPDX-License-Identifier: MPL-2.0
include $(TOPDIR)/rules.mk

PKG_NAME:=nagi-rules
PKG_VERSION:=0.2.0
PKG_RELEASE:=10
PKG_LICENSE:=MPL-2.0 MIT WTFPL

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
	$(INSTALL_DIR) $(1)/usr/share/nagi/rules
	$(INSTALL_DATA) ./data/*.txt ./data/manifest.json $(1)/usr/share/nagi/rules/
	if [ -d ./data/official ]; then \
		$(INSTALL_DIR) $(1)/usr/share/nagi/official-rules; \
		$(INSTALL_DATA) ./data/official/url ./data/official/rules.pub $(1)/usr/share/nagi/official-rules/; \
	fi
endef

$(eval $(call BuildPackage,nagi-rules))
