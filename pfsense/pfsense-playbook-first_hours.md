#### Firewall Playbook/Runbook 
##### Part 1 - first 30-45m
1. Admin adjustments (console)
  - [ ] Change the password (from the console - yeah you gonna type it)
    - option 8 for a shell 
      - mkdir ~/artifacts 
      - copy config.xml into the artifacts directory 
      - logout and choose option 3 or "pfSsh.php playback changepassword admin"
  - [ ] verify SSH is enabled 
    - option 14 on the login menu

2. perform mitigation of XSS using the admin user (ssh with root)
  - [ ] login with ssh as root
  - [ ] collect artifacts for later 
    - archive /usr/local/www/* recursive (tar.gz)
    - bundle them together (this can be done later)
      - scp them back to your box
      - delete them from the firewall
      - put them in the repo.
  - [ ] (Script) Add Content Security Policy header to webgui.php.inc (minor breakage, does not appear to prevent adding rules, alias, or objects)
    - why: xss! https://docs.netgate.com/downloads/pfSense-SA-15_07.webgui.asc, https://docs.netgate.com/downloads/pfSense-SA-15_08.webgui.asc, https://docs.netgate.com/downloads/pfSense-SA-15_11.webgui.asc
  - [ ] run curl command to verify CSP header is present

3. Create new users (ssh with root and new user)
  - [ ] (Script) add new user with admin privs (ssh keys included)
  - [ ] (Script) add user (temporarily) to the wheel group "pw groupmod wheel -m [user]"
  - [ ] test that the new user is able to log in via SSH
  - [ ] verify can run su (will still need root password)

4. console/ssh/user hardening (ssh with new user)
  - [ ] log out of root (still logged in as new user)
  - [ ] (Script) disable admin
  - [ ] (Script) password protect console
  - [ ] (Script) change admin password (again) "pfSsh.php playback changepassword admin"
  - [ ] test console access with new user (note that you should still be logged in with ssh)
  - [ ] add ssh key for new user if you did not during creation (shame on you).
  - [ ] test ssh key for new user
  - [ ] (Script) disable passwords for ssh
  - [ ] (Script) add 1-2 additional new users (this can be done later)
  
5. run checks on the files (ssh with new user)
  - [ ] (Script) check for Strangers - files not part of the default install
  - [ ] (Script) check for Outliers - files that have changed from the default install
  

6. Mitigate vulnerable pages. (ssh with new user)
  - we cannot upgrade. burn what is not useful in /usr/local/www/
    - [ ] delete pkg.php - https://docs.netgate.com/downloads/pfSense-SA-15_09.webgui.asc
    - [ ] delete wizard.php - https://docs.netgate.com/downloads/pfSense-SA-15_09.webgui.asc
    - [ ] delete captiveportal php - https://docs.netgate.com/downloads/pfSense-SA-15_10.captiveportal.asc
    - [ ] delete status_rrd_graph_img.php  - https://docs.netgate.com/downloads/pfSense-SA-16_01.webgui.asc
 
7. Verify discrepancies from step 5 plus addtional file checks (ssh new user)
  - [ ] delete any extra php files
  - [ ] review any changed files that were not deleted in step 5 
    - delete if suspect
    - restore from the artifact if required 
  - [ ] delete all ssh keys from authorized_keys for root
8. earlyshellcommand work (ssh new user)
   -  earlyshellcommands 
    - [ ] add rule wrapper script (empty for the moment) /usr/local/etc/webguibootstrap
      - make sure that file exists and is executable.
    - [ ] add new user to wheel until users are modified (should have just one user) 
      - "pw groupmod wheel -m your_username"
    - [ ] add read-only mount command
  - consult any higher power you may feel the need to
  - [ ] reboot

9. After checks (ssh new user)
     - [ ] verify everything came up
     - [ ] verify ssh is key only
     - [ ] verify that filesystem is read-only.
     - [ ] verify user in wheel
     - [ ] verify CSP
     - [ ] (script) remove ssh keys for admin/root
     - [ ] (script) verify authorized_keys for system
       - the only keys on the system should be ours and we are not adding any more.
       - we might rotate them later.

---

That is a pretty busy 30-45 mins. Longer if something went wrong.  
You never logged in to the web console.

---

#### The next hour is about
- Reviewing the existing policy
- Building a basic policy that is focused on limiting traffic to only the necessary
- logging rule hits so that the firewall sees what is passing through it.
- monitoring the good work that you have done so far
  - ensuring admin stays disabled
  - watching the auth logs
  - watching for stray ssh keys
  - watching the web logs
  - watching the web directory for changes

Maybe in the third hour you get to watch some traffic.
