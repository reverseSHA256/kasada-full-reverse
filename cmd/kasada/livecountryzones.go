package main

// Exit-geo time zones, MEASURED not invented.
//
// Kasada's fingerprint carries the realm's zone three ways: the IANA name from
// Intl.DateTimeFormat().resolvedOptions(), getTimezoneOffset(), and the long
// zone name V8 prints in parentheses from Date.prototype.toString. A session
// whose exit sits in Jordan while all three say India is incoherent, and the
// catmouse solver's own documentation requires the zone to come from a lookup
// through the SAME proxy the solve runs through. That is third-party solver
// documentation, not Kasada's, so it motivates this table; it does not by
// itself establish any server-acceptance claim.
//
// Every column was read out of V8's ICU with Node v24.21.0 (the engine family
// Chrome uses), at 2026-01-15 and 2026-07-15 UTC:
//
//	new Intl.Locale("und-"+cc).getTimeZones()                  // country -> zones
//	new Intl.DateTimeFormat("en", {timeZone: z})               // ICU canonical id
//	  .resolvedOptions().timeZone
//	TZ=<z> node: new Date(t).toString() / getTimezoneOffset()  // long name, offset
//
// The long name is the one Date.prototype.toString prints, because that is
// what the SDK reads (livematch904.go). Intl's timeZoneName:"long" is NOT the
// same string: it gives "GMT+01:00" for Africa/Casablanca where toString says
// "Western European Summer Time", and "St." where toString says "St" for
// America/Miquelon. The MA row was taken from Intl until 2026-10-30.
//
// Three things came out of that and none were guessable:
//
//  1. The id must be ICU's canonical form, which is the legacy alias: India is
//     "Asia/Calcutta" (not Kolkata), Vietnam "Asia/Saigon", Ukraine
//     "Europe/Kiev". This agrees with the already-measured Chrome behaviour
//     recorded in liveintl.go.
//  2. The long name is NOT always a country name. Asia/Amman prints
//     "GMT+03:00". Writing "Jordan Standard Time" would have been wrong.
//  3. The name and offset both move with daylight saving (36 of 115
//     countries), so the row is chosen at solve time by matching Go's own
//     tzdata offset, never by month or hemisphere arithmetic.
//
// tzdata's zone.tab was tried first and REJECTED: its first entry per country
// is alphabetical, not primary, which handed Ukraine Europe/Simferopol and so
// Moscow time. For the 16 countries ICU lists more than one zone for, the zone
// below is a deliberate pick of the capital or most populous one
// (AU, CA, CD, CL, CY, DE, ES, ID, KZ, MN, MX, MY, PT, UA, US, UZ, and since
// 2026-10-30 AR, BR, CN, EC, FM, GL, KI, MH, NZ, PF, PG, PS, RU, UM) and is
// the one judgement call in this file.
//
// Coverage is every current ISO country ICU knows (246). It was 115, the
// exits one pool had shown, and a coldproxy exit in NL (absent) left the realm
// on Asia/Calcutta: exit_zone_applied=false, 2026-10-30. Withdrawn codes
// (DD, SU, UK, YU, ...) and Antarctica are left out; Cloudflare's loc= does
// not report them.

// liveCountryZone is one country's zone with V8's long name at each of two
// sample dates. janName/janMinutes is 15 January, julName/julMinutes 15 July,
// both in getTimezoneOffset's sign convention: minutes to ADD to reach UTC.
type liveCountryZone struct {
	zone       string
	janName    string
	janMinutes int
	julName    string
	julMinutes int
}

// liveCountryZones is keyed by the two-letter country code the Cloudflare
// trace reports as loc=.
var liveCountryZones = map[string]liveCountryZone{
	"AD": {"Europe/Andorra", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"AE": {"Asia/Dubai", "Gulf Standard Time", -240, "Gulf Standard Time", -240},
	"AF": {"Asia/Kabul", "Afghanistan Time", -270, "Afghanistan Time", -270},
	"AG": {"America/Antigua", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"AI": {"America/Anguilla", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"AL": {"Europe/Tirane", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"AM": {"Asia/Yerevan", "Armenia Standard Time", -240, "Armenia Standard Time", -240},
	"AO": {"Africa/Luanda", "West Africa Time", -60, "West Africa Time", -60},
	"AR": {"America/Buenos_Aires", "Argentina Standard Time", 180, "Argentina Standard Time", 180},
	"AS": {"Pacific/Pago_Pago", "American Samoa Standard Time", 660, "American Samoa Standard Time", 660},
	"AT": {"Europe/Vienna", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"AU": {"Australia/Sydney", "Australian Eastern Daylight Time", -660, "Australian Eastern Standard Time", -600},
	"AW": {"America/Aruba", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"AX": {"Europe/Mariehamn", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"AZ": {"Asia/Baku", "Azerbaijan Standard Time", -240, "Azerbaijan Standard Time", -240},
	"BA": {"Europe/Sarajevo", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"BB": {"America/Barbados", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"BD": {"Asia/Dhaka", "Bangladesh Standard Time", -360, "Bangladesh Standard Time", -360},
	"BE": {"Europe/Brussels", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"BF": {"Africa/Ouagadougou", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"BG": {"Europe/Sofia", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"BH": {"Asia/Bahrain", "Arabian Standard Time", -180, "Arabian Standard Time", -180},
	"BI": {"Africa/Bujumbura", "Central Africa Time", -120, "Central Africa Time", -120},
	"BJ": {"Africa/Porto-Novo", "West Africa Time", -60, "West Africa Time", -60},
	"BL": {"America/St_Barthelemy", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"BM": {"Atlantic/Bermuda", "Atlantic Standard Time", 240, "Atlantic Daylight Time", 180},
	"BN": {"Asia/Brunei", "Brunei Time", -480, "Brunei Time", -480},
	"BO": {"America/La_Paz", "Bolivia Time", 240, "Bolivia Time", 240},
	"BQ": {"America/Kralendijk", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"BR": {"America/Sao_Paulo", "Brasilia Standard Time", 180, "Brasilia Standard Time", 180},
	"BS": {"America/Nassau", "Eastern Standard Time", 300, "Eastern Daylight Time", 240},
	"BT": {"Asia/Thimphu", "Bhutan Time", -360, "Bhutan Time", -360},
	"BW": {"Africa/Gaborone", "Central Africa Time", -120, "Central Africa Time", -120},
	"BY": {"Europe/Minsk", "Moscow Standard Time", -180, "Moscow Standard Time", -180},
	"BZ": {"America/Belize", "Central Standard Time", 360, "Central Standard Time", 360},
	"CA": {"America/Toronto", "Eastern Standard Time", 300, "Eastern Daylight Time", 240},
	"CC": {"Indian/Cocos", "Cocos Islands Time", -390, "Cocos Islands Time", -390},
	"CD": {"Africa/Kinshasa", "West Africa Time", -60, "West Africa Time", -60},
	"CF": {"Africa/Bangui", "West Africa Time", -60, "West Africa Time", -60},
	"CG": {"Africa/Brazzaville", "West Africa Time", -60, "West Africa Time", -60},
	"CH": {"Europe/Zurich", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"CI": {"Africa/Abidjan", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"CK": {"Pacific/Rarotonga", "Cook Islands Standard Time", 600, "Cook Islands Standard Time", 600},
	"CL": {"America/Santiago", "Chile Summer Time", 180, "Chile Standard Time", 240},
	"CM": {"Africa/Douala", "West Africa Time", -60, "West Africa Time", -60},
	"CN": {"Asia/Shanghai", "China Standard Time", -480, "China Standard Time", -480},
	"CO": {"America/Bogota", "Colombia Standard Time", 300, "Colombia Standard Time", 300},
	"CR": {"America/Costa_Rica", "Central Standard Time", 360, "Central Standard Time", 360},
	"CU": {"America/Havana", "Cuba Standard Time", 300, "Cuba Daylight Time", 240},
	"CV": {"Atlantic/Cape_Verde", "Cape Verde Standard Time", 60, "Cape Verde Standard Time", 60},
	"CW": {"America/Curacao", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"CX": {"Indian/Christmas", "Christmas Island Time", -420, "Christmas Island Time", -420},
	"CY": {"Asia/Nicosia", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"CZ": {"Europe/Prague", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"DE": {"Europe/Berlin", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"DJ": {"Africa/Djibouti", "East Africa Time", -180, "East Africa Time", -180},
	"DK": {"Europe/Copenhagen", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"DM": {"America/Dominica", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"DO": {"America/Santo_Domingo", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"DZ": {"Africa/Algiers", "Central European Standard Time", -60, "Central European Standard Time", -60},
	"EC": {"America/Guayaquil", "Ecuador Time", 300, "Ecuador Time", 300},
	"EE": {"Europe/Tallinn", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"EG": {"Africa/Cairo", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"EH": {"Africa/El_Aaiun", "Western European Summer Time", -60, "Western European Summer Time", -60},
	"ER": {"Africa/Asmera", "East Africa Time", -180, "East Africa Time", -180},
	"ES": {"Europe/Madrid", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"ET": {"Africa/Addis_Ababa", "East Africa Time", -180, "East Africa Time", -180},
	"FI": {"Europe/Helsinki", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"FJ": {"Pacific/Fiji", "Fiji Standard Time", -720, "Fiji Standard Time", -720},
	"FK": {"Atlantic/Stanley", "Falkland Islands Standard Time", 180, "Falkland Islands Standard Time", 180},
	"FM": {"Pacific/Ponape", "Pohnpei Time", -660, "Pohnpei Time", -660},
	"FO": {"Atlantic/Faeroe", "Western European Standard Time", 0, "Western European Summer Time", -60},
	"FR": {"Europe/Paris", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"GA": {"Africa/Libreville", "West Africa Time", -60, "West Africa Time", -60},
	"GB": {"Europe/London", "Greenwich Mean Time", 0, "British Summer Time", -60},
	"GD": {"America/Grenada", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"GE": {"Asia/Tbilisi", "Georgia Standard Time", -240, "Georgia Standard Time", -240},
	"GF": {"America/Cayenne", "French Guiana Time", 180, "French Guiana Time", 180},
	"GG": {"Europe/Guernsey", "Greenwich Mean Time", 0, "GMT+01:00", -60},
	"GH": {"Africa/Accra", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"GI": {"Europe/Gibraltar", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"GL": {"America/Godthab", "Greenland Standard Time", 120, "Greenland Summer Time", 60},
	"GM": {"Africa/Banjul", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"GN": {"Africa/Conakry", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"GP": {"America/Guadeloupe", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"GQ": {"Africa/Malabo", "West Africa Time", -60, "West Africa Time", -60},
	"GR": {"Europe/Athens", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"GS": {"Atlantic/South_Georgia", "South Georgia Time", 120, "South Georgia Time", 120},
	"GT": {"America/Guatemala", "Central Standard Time", 360, "Central Standard Time", 360},
	"GU": {"Pacific/Guam", "Chamorro Standard Time", -600, "Chamorro Standard Time", -600},
	"GW": {"Africa/Bissau", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"GY": {"America/Guyana", "Guyana Time", 240, "Guyana Time", 240},
	"HK": {"Asia/Hong_Kong", "Hong Kong Standard Time", -480, "Hong Kong Standard Time", -480},
	"HN": {"America/Tegucigalpa", "Central Standard Time", 360, "Central Standard Time", 360},
	"HR": {"Europe/Zagreb", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"HT": {"America/Port-au-Prince", "Eastern Standard Time", 300, "Eastern Daylight Time", 240},
	"HU": {"Europe/Budapest", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"ID": {"Asia/Jakarta", "Western Indonesia Time", -420, "Western Indonesia Time", -420},
	"IE": {"Europe/Dublin", "Greenwich Mean Time", 0, "Irish Standard Time", -60},
	"IL": {"Asia/Jerusalem", "Israel Standard Time", -120, "Israel Daylight Time", -180},
	"IM": {"Europe/Isle_of_Man", "Greenwich Mean Time", 0, "GMT+01:00", -60},
	"IN": {"Asia/Calcutta", "India Standard Time", -330, "India Standard Time", -330},
	"IO": {"Indian/Chagos", "Indian Ocean Time", -360, "Indian Ocean Time", -360},
	"IQ": {"Asia/Baghdad", "Arabian Standard Time", -180, "Arabian Standard Time", -180},
	"IR": {"Asia/Tehran", "Iran Standard Time", -210, "Iran Standard Time", -210},
	"IS": {"Atlantic/Reykjavik", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"IT": {"Europe/Rome", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"JE": {"Europe/Jersey", "Greenwich Mean Time", 0, "GMT+01:00", -60},
	"JM": {"America/Jamaica", "Eastern Standard Time", 300, "Eastern Standard Time", 300},
	"JO": {"Asia/Amman", "GMT+03:00", -180, "GMT+03:00", -180},
	"JP": {"Asia/Tokyo", "Japan Standard Time", -540, "Japan Standard Time", -540},
	"KE": {"Africa/Nairobi", "East Africa Time", -180, "East Africa Time", -180},
	"KG": {"Asia/Bishkek", "Kyrgyzstan Time", -360, "Kyrgyzstan Time", -360},
	"KH": {"Asia/Phnom_Penh", "Indochina Time", -420, "Indochina Time", -420},
	"KI": {"Pacific/Tarawa", "Gilbert Islands Time", -720, "Gilbert Islands Time", -720},
	"KM": {"Indian/Comoro", "East Africa Time", -180, "East Africa Time", -180},
	"KN": {"America/St_Kitts", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"KP": {"Asia/Pyongyang", "Korean Standard Time", -540, "Korean Standard Time", -540},
	"KR": {"Asia/Seoul", "Korean Standard Time", -540, "Korean Standard Time", -540},
	"KW": {"Asia/Kuwait", "Arabian Standard Time", -180, "Arabian Standard Time", -180},
	"KY": {"America/Cayman", "Eastern Standard Time", 300, "Eastern Standard Time", 300},
	"KZ": {"Asia/Almaty", "Kazakhstan Time", -300, "Kazakhstan Time", -300},
	"LA": {"Asia/Vientiane", "Indochina Time", -420, "Indochina Time", -420},
	"LB": {"Asia/Beirut", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"LC": {"America/St_Lucia", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"LI": {"Europe/Vaduz", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"LK": {"Asia/Colombo", "India Standard Time", -330, "India Standard Time", -330},
	"LR": {"Africa/Monrovia", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"LS": {"Africa/Maseru", "South Africa Standard Time", -120, "South Africa Standard Time", -120},
	"LT": {"Europe/Vilnius", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"LU": {"Europe/Luxembourg", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"LV": {"Europe/Riga", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"LY": {"Africa/Tripoli", "Eastern European Standard Time", -120, "Eastern European Standard Time", -120},
	"MA": {"Africa/Casablanca", "Western European Summer Time", -60, "Western European Summer Time", -60},
	"MC": {"Europe/Monaco", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"MD": {"Europe/Chisinau", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"ME": {"Europe/Podgorica", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"MF": {"America/Marigot", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"MG": {"Indian/Antananarivo", "East Africa Time", -180, "East Africa Time", -180},
	"MH": {"Pacific/Majuro", "Marshall Islands Time", -720, "Marshall Islands Time", -720},
	"MK": {"Europe/Skopje", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"ML": {"Africa/Bamako", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"MM": {"Asia/Rangoon", "Myanmar Time", -390, "Myanmar Time", -390},
	"MN": {"Asia/Ulaanbaatar", "Ulaanbaatar Standard Time", -480, "Ulaanbaatar Standard Time", -480},
	"MO": {"Asia/Macau", "China Standard Time", -480, "China Standard Time", -480},
	"MP": {"Pacific/Saipan", "Chamorro Standard Time", -600, "Chamorro Standard Time", -600},
	"MQ": {"America/Martinique", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"MR": {"Africa/Nouakchott", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"MS": {"America/Montserrat", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"MT": {"Europe/Malta", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"MU": {"Indian/Mauritius", "Mauritius Standard Time", -240, "Mauritius Standard Time", -240},
	"MV": {"Indian/Maldives", "Maldives Time", -300, "Maldives Time", -300},
	"MW": {"Africa/Blantyre", "Central Africa Time", -120, "Central Africa Time", -120},
	"MX": {"America/Mexico_City", "Central Standard Time", 360, "Central Standard Time", 360},
	"MY": {"Asia/Kuala_Lumpur", "Malaysia Time", -480, "Malaysia Time", -480},
	"MZ": {"Africa/Maputo", "Central Africa Time", -120, "Central Africa Time", -120},
	"NA": {"Africa/Windhoek", "Central Africa Time", -120, "Central Africa Time", -120},
	"NC": {"Pacific/Noumea", "New Caledonia Standard Time", -660, "New Caledonia Standard Time", -660},
	"NE": {"Africa/Niamey", "West Africa Time", -60, "West Africa Time", -60},
	"NF": {"Pacific/Norfolk", "Norfolk Island Daylight Time", -720, "Norfolk Island Standard Time", -660},
	"NG": {"Africa/Lagos", "West Africa Time", -60, "West Africa Time", -60},
	"NI": {"America/Managua", "Central Standard Time", 360, "Central Standard Time", 360},
	"NL": {"Europe/Amsterdam", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"NO": {"Europe/Oslo", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"NP": {"Asia/Katmandu", "Nepal Time", -345, "Nepal Time", -345},
	"NR": {"Pacific/Nauru", "Nauru Time", -720, "Nauru Time", -720},
	"NU": {"Pacific/Niue", "Niue Time", 660, "Niue Time", 660},
	"NZ": {"Pacific/Auckland", "New Zealand Daylight Time", -780, "New Zealand Standard Time", -720},
	"OM": {"Asia/Muscat", "Gulf Standard Time", -240, "Gulf Standard Time", -240},
	"PA": {"America/Panama", "Eastern Standard Time", 300, "Eastern Standard Time", 300},
	"PE": {"America/Lima", "Peru Standard Time", 300, "Peru Standard Time", 300},
	"PF": {"Pacific/Tahiti", "Tahiti Time", 600, "Tahiti Time", 600},
	"PG": {"Pacific/Port_Moresby", "Papua New Guinea Time", -600, "Papua New Guinea Time", -600},
	"PH": {"Asia/Manila", "Philippine Standard Time", -480, "Philippine Standard Time", -480},
	"PK": {"Asia/Karachi", "Pakistan Standard Time", -300, "Pakistan Standard Time", -300},
	"PL": {"Europe/Warsaw", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"PM": {"America/Miquelon", "St Pierre & Miquelon Standard Time", 180, "St Pierre & Miquelon Daylight Time", 120},
	"PN": {"Pacific/Pitcairn", "Pitcairn Time", 480, "Pitcairn Time", 480},
	"PR": {"America/Puerto_Rico", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"PS": {"Asia/Hebron", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"PT": {"Europe/Lisbon", "Western European Standard Time", 0, "Western European Summer Time", -60},
	"PW": {"Pacific/Palau", "Palau Time", -540, "Palau Time", -540},
	"PY": {"America/Asuncion", "Paraguay Standard Time", 180, "Paraguay Standard Time", 180},
	"QA": {"Asia/Qatar", "Arabian Standard Time", -180, "Arabian Standard Time", -180},
	"RE": {"Indian/Reunion", "Réunion Time", -240, "Réunion Time", -240},
	"RO": {"Europe/Bucharest", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"RS": {"Europe/Belgrade", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"RU": {"Europe/Moscow", "Moscow Standard Time", -180, "Moscow Standard Time", -180},
	"RW": {"Africa/Kigali", "Central Africa Time", -120, "Central Africa Time", -120},
	"SA": {"Asia/Riyadh", "Arabian Standard Time", -180, "Arabian Standard Time", -180},
	"SB": {"Pacific/Guadalcanal", "Solomon Islands Time", -660, "Solomon Islands Time", -660},
	"SC": {"Indian/Mahe", "Seychelles Time", -240, "Seychelles Time", -240},
	"SD": {"Africa/Khartoum", "Central Africa Time", -120, "Central Africa Time", -120},
	"SE": {"Europe/Stockholm", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"SG": {"Asia/Singapore", "Singapore Standard Time", -480, "Singapore Standard Time", -480},
	"SH": {"Atlantic/St_Helena", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"SI": {"Europe/Ljubljana", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"SJ": {"Arctic/Longyearbyen", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"SK": {"Europe/Bratislava", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"SL": {"Africa/Freetown", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"SM": {"Europe/San_Marino", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"SN": {"Africa/Dakar", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"SO": {"Africa/Mogadishu", "East Africa Time", -180, "East Africa Time", -180},
	"SR": {"America/Paramaribo", "Suriname Time", 180, "Suriname Time", 180},
	"SS": {"Africa/Juba", "Central Africa Time", -120, "Central Africa Time", -120},
	"ST": {"Africa/Sao_Tome", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"SV": {"America/El_Salvador", "Central Standard Time", 360, "Central Standard Time", 360},
	"SX": {"America/Lower_Princes", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"SY": {"Asia/Damascus", "GMT+03:00", -180, "GMT+03:00", -180},
	"SZ": {"Africa/Mbabane", "South Africa Standard Time", -120, "South Africa Standard Time", -120},
	"TC": {"America/Grand_Turk", "Eastern Standard Time", 300, "Eastern Daylight Time", 240},
	"TD": {"Africa/Ndjamena", "West Africa Time", -60, "West Africa Time", -60},
	"TF": {"Indian/Kerguelen", "French Southern & Antarctic Time", -300, "French Southern & Antarctic Time", -300},
	"TG": {"Africa/Lome", "Greenwich Mean Time", 0, "Greenwich Mean Time", 0},
	"TH": {"Asia/Bangkok", "Indochina Time", -420, "Indochina Time", -420},
	"TJ": {"Asia/Dushanbe", "Tajikistan Time", -300, "Tajikistan Time", -300},
	"TK": {"Pacific/Fakaofo", "Tokelau Time", -780, "Tokelau Time", -780},
	"TL": {"Asia/Dili", "Timor-Leste Time", -540, "Timor-Leste Time", -540},
	"TM": {"Asia/Ashgabat", "Turkmenistan Standard Time", -300, "Turkmenistan Standard Time", -300},
	"TN": {"Africa/Tunis", "Central European Standard Time", -60, "Central European Standard Time", -60},
	"TO": {"Pacific/Tongatapu", "Tonga Standard Time", -780, "Tonga Standard Time", -780},
	"TR": {"Europe/Istanbul", "Türkiye Standard Time", -180, "Türkiye Standard Time", -180},
	"TT": {"America/Port_of_Spain", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"TV": {"Pacific/Funafuti", "Tuvalu Time", -720, "Tuvalu Time", -720},
	"TW": {"Asia/Taipei", "Taiwan Standard Time", -480, "Taiwan Standard Time", -480},
	"TZ": {"Africa/Dar_es_Salaam", "East Africa Time", -180, "East Africa Time", -180},
	"UA": {"Europe/Kiev", "Eastern European Standard Time", -120, "Eastern European Summer Time", -180},
	"UG": {"Africa/Kampala", "East Africa Time", -180, "East Africa Time", -180},
	"UM": {"Pacific/Midway", "American Samoa Standard Time", 660, "American Samoa Standard Time", 660},
	"US": {"America/New_York", "Eastern Standard Time", 300, "Eastern Daylight Time", 240},
	"UY": {"America/Montevideo", "Uruguay Standard Time", 180, "Uruguay Standard Time", 180},
	"UZ": {"Asia/Tashkent", "Uzbekistan Standard Time", -300, "Uzbekistan Standard Time", -300},
	"VA": {"Europe/Vatican", "Central European Standard Time", -60, "Central European Summer Time", -120},
	"VC": {"America/St_Vincent", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"VE": {"America/Caracas", "Venezuela Time", 240, "Venezuela Time", 240},
	"VG": {"America/Tortola", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"VI": {"America/St_Thomas", "Atlantic Standard Time", 240, "Atlantic Standard Time", 240},
	"VN": {"Asia/Saigon", "Indochina Time", -420, "Indochina Time", -420},
	"VU": {"Pacific/Efate", "Vanuatu Standard Time", -660, "Vanuatu Standard Time", -660},
	"WF": {"Pacific/Wallis", "Wallis & Futuna Time", -720, "Wallis & Futuna Time", -720},
	"WS": {"Pacific/Apia", "Samoa Standard Time", -780, "Samoa Standard Time", -780},
	"YE": {"Asia/Aden", "Arabian Standard Time", -180, "Arabian Standard Time", -180},
	"YT": {"Indian/Mayotte", "East Africa Time", -180, "East Africa Time", -180},
	"ZA": {"Africa/Johannesburg", "South Africa Standard Time", -120, "South Africa Standard Time", -120},
	"ZM": {"Africa/Lusaka", "Central Africa Time", -120, "Central Africa Time", -120},
	"ZW": {"Africa/Harare", "Central Africa Time", -120, "Central Africa Time", -120},
}
