-- Setup dialogs for vault-ssh-agent, run with osascript. All text arrives as
-- arguments (never interpolated into this script):
--   "choose"  message, default index, one item each   -> the chosen item
--   "confirm" message, default button ("Yes"/"No")    -> "Yes" or "No"
--   "text"    message, default answer                 -> the answer
--   "secret"  message                                 -> the answer
--   "info"    message
--   "admin"   message, shell command, run as an administrator
-- Cancel ends the script with error -128.
on run argv
	set mode to item 1 of argv
	set msg to item 2 of argv
	set theTitle to "Vault SSH Agent"
	if mode is "admin" then
		do shell script (item 3 of argv) with prompt msg with administrator privileges
		return ""
	end if
	activate
	if mode is "choose" then
		set theItems to items 4 thru -1 of argv
		set theDefault to item ((item 3 of argv) as integer) of theItems
		set picked to choose from list theItems with title theTitle with prompt msg default items {theDefault} OK button name "Continue" cancel button name "Cancel"
		if picked is false then error number -128
		return item 1 of picked
	else if mode is "confirm" then
		return button returned of (display dialog msg with title theTitle buttons {"Cancel", "No", "Yes"} default button (item 3 of argv) cancel button "Cancel")
	else if mode is "text" then
		return text returned of (display dialog msg default answer (item 3 of argv) with title theTitle buttons {"Cancel", "Continue"} default button "Continue" cancel button "Cancel")
	else if mode is "secret" then
		return text returned of (display dialog msg default answer "" with title theTitle buttons {"Cancel", "Continue"} default button "Continue" cancel button "Cancel" with hidden answer)
	end if
	display dialog msg with title theTitle buttons {"OK"} default button "OK"
	return ""
end run
