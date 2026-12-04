check-digest:
	../../ldns-zone-digest-debug -v -s 241 example.com example.com.zone

check-zone:
	named-checkzone -i none example example.zone || ldns-read-zone example.zone >/dev/null
