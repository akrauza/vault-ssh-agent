-- Approval dialog for vault-ssh-agent, run with osascript. All text arrives
-- as arguments (never interpolated into this script):
--   mode ("choose" | "confirm"), headline, summary, notes, fingerprint,
--   OK title, cancel title, then (choose only) one label per account.
-- notes and fingerprint may be empty.
-- Prints the 1-based index of the chosen account (choose), 1 (confirm
-- allowed), or 0 (cancelled / denied).
use AppleScript version "2.4"
use framework "Foundation"
use framework "AppKit"
use scripting additions

on run argv
	set ca to current application
	set mode to item 1 of argv
	set headline to item 2 of argv
	set summary to item 3 of argv
	set notes to item 4 of argv
	set fingerprint to item 5 of argv
	set okTitle to item 6 of argv
	set cancelTitle to item 7 of argv
	set choices to {}
	if (count of argv) > 7 then set choices to items 8 thru -1 of argv
	set viewWidth to 340

	set nsApp to ca's NSApplication's sharedApplication()
	nsApp's setActivationPolicy:(ca's NSApplicationActivationPolicyAccessory)
	-- macOS 14+ may refuse to let a background process take focus; then the
	-- alert appears inactive until clicked, and stray keystrokes can't answer it.
	nsApp's activateIgnoringOtherApps:true
	if (nsApp's respondsToSelector:"activate") as boolean then nsApp's |activate|()

	set theAlert to ca's NSAlert's alloc()'s init()
	theAlert's setMessageText:headline
	theAlert's setInformativeText:summary
	set img to ca's NSImage's imageWithSystemSymbolName:"key.horizontal.fill" accessibilityDescription:"vault-ssh-agent"
	if img is not missing value then
		set cfg to ca's NSImageSymbolConfiguration's configurationWithPointSize:40 weight:(ca's NSFontWeightRegular)
		theAlert's setIcon:(img's imageWithSymbolConfiguration:cfg)
	end if
	theAlert's addButtonWithTitle:okTitle
	set cancelButton to theAlert's addButtonWithTitle:cancelTitle
	cancelButton's setKeyEquivalent:(character id 27)

	-- Details go in an accessory view: smaller secondary text, and the
	-- fingerprint monospaced so it wraps cleanly and can be copied.
	set stack to ca's NSStackView's stackViewWithViews:{}
	stack's setOrientation:(ca's NSUserInterfaceLayoutOrientationVertical)
	stack's setAlignment:(ca's NSLayoutAttributeLeading)
	stack's setSpacing:6
	-- line the details up with the headline and summary text
	stack's setEdgeInsets:{|top|:0, |left|:6, |bottom|:0, |right|:0}
	if notes is not "" then
		set notesField to ca's NSTextField's wrappingLabelWithString:notes
		notesField's setFont:(ca's NSFont's systemFontOfSize:(ca's NSFont's smallSystemFontSize()))
		notesField's setTextColor:(ca's NSColor's secondaryLabelColor())
		notesField's setPreferredMaxLayoutWidth:viewWidth
		stack's addArrangedSubview:notesField
	end if
	if fingerprint is not "" then
		set fpField to ca's NSTextField's wrappingLabelWithString:fingerprint
		fpField's setFont:(ca's NSFont's monospacedSystemFontOfSize:10.5 weight:(ca's NSFontWeightRegular))
		fpField's setTextColor:(ca's NSColor's secondaryLabelColor())
		fpField's setSelectable:true
		(fpField's cell())'s setLineBreakMode:(ca's NSLineBreakByCharWrapping)
		fpField's setPreferredMaxLayoutWidth:viewWidth
		stack's addArrangedSubview:fpField
	end if
	set thePopup to missing value
	if mode is "choose" then
		set thePopup to ca's NSPopUpButton's alloc()'s initWithFrame:{{0, 0}, {viewWidth, 26}} pullsDown:false
		thePopup's addItemWithTitle:"Choose an account…"
		repeat with c in choices
			(thePopup's addItemWithTitle:(c as text))
		end repeat
		stack's setCustomSpacing:12 afterView:(stack's arrangedSubviews()'s lastObject())
		stack's addArrangedSubview:thePopup
		(thePopup's widthAnchor()'s constraintEqualToConstant:viewWidth)'s setActive:true
	end if
	(stack's widthAnchor()'s constraintEqualToConstant:(viewWidth + 6))'s setActive:true
	stack's setFrameSize:(stack's fittingSize())
	theAlert's setAccessoryView:stack

	theAlert's layout()
	theAlert's |window|()'s setLevel:(ca's NSFloatingWindowLevel)
	if thePopup is not missing value then theAlert's |window|()'s setInitialFirstResponder:thePopup

	repeat
		set r to theAlert's runModal()
		if r is not 1000 then return "0" -- NSAlertFirstButtonReturn
		if mode is "confirm" then return "1"
		set i to (thePopup's indexOfSelectedItem()) as integer
		if i > 0 then return i as text
		theAlert's setInformativeText:(summary & return & return & "Pick an account first.")
	end repeat
end run
