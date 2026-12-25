# Renders docs/demo.gif with https://github.com/charmbracelet/vhs
# The hidden block opens a Linux VM (Lima, named "default") where /tmp/wisp-demo holds:
#   bin/wisp                  a Wisp release binary
#   python/                   python:3.12-slim, unpacked with `wisp import`
#   agent/hello.py            prints "hello from Python" and platform.python_version()
#   agent/fetch.py            opens the URL in argv[1] with urllib and prints the
#                             status, or "BLOCKED:" and the error it got
# Run `vhs demo.tape` from docs/.
Output demo.gif
Set Shell "bash"
Set FontSize 22
Set Width 1300
Set Height 500
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 14ms
Set Framerate 20

Hide
Type "limactl shell --workdir /tmp/wisp-demo default bash --norc"
Enter
Sleep 3s
Type `export PATH=$PWD/bin:$PATH PS1='\[\e[1;32m\]$\[\e[0m\] '; clear`
Enter
Sleep 1s
Show

Type@4ms "alias sandbox='wisp --rootfs python/rootfs --image-config python/wisp-image.json --input agent:/agent'"
Enter
Sleep 500ms
Enter
Type "# Run an agent's code in a fresh sandbox"
Enter
Type "sandbox -- python3 /agent/hello.py"
Enter
Sleep 1300ms
Enter
Type "# No network by default"
Enter
Type "sandbox -- python3 /agent/fetch.py https://example.com"
Enter
Sleep 2s
Enter
Type "# Allow only the hosts you choose"
Enter
Type "sandbox --net proxy --net-allow pypi.org -- python3 /agent/fetch.py https://pypi.org"
Enter
Sleep 2200ms
Hide
Type "clear"
Enter
Sleep 300ms
Show
Type "# Let it delete everything in a folder..."
Enter
Type "sandbox --writable / -- sh -c 'rm -rf /usr/share/*; ls /usr/share | wc -l'"
Enter
Sleep 1700ms
Enter
Type "# ...and the next sandbox still starts clean"
Enter
Type "sandbox -- sh -c 'ls /usr/share | wc -l'"
Enter
Sleep 2s
Enter
Type "# Try it: pip install wisp-sandbox"
Sleep 3s
