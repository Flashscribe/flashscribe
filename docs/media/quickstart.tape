# The README's quickstart GIF, recorded with VHS (https://github.com/charmbracelet/vhs):
#
#   vhs docs/media/quickstart.tape        # writes docs/media/quickstart.gif
#
# Needs Docker and the tagged image pulled beforehand (so the GIF does not
# show a download), and `fsc` on the PATH.

Output docs/media/quickstart.gif
Set Shell bash
Set FontSize 18
Set Width 1200
Set Height 640
Set TypingSpeed 40ms
Set Theme "Builtin Dark"

Hide
Type "docker rm -f flashscribe >/dev/null 2>&1; docker volume rm fsdata >/dev/null 2>&1; clear" Enter
Show

Type "docker run -d --name flashscribe -p 9000:9000 -v fsdata:/data -e FLASHSCRIBE_ROOT_USER=admin -e FLASHSCRIBE_ROOT_PASSWORD=change-me-please ghcr.io/flashscribe/flashscribe" Enter
Sleep 3s
Type "fsc alias set local http://localhost:9000 admin change-me-please" Enter
Sleep 1s
Type "fsc mb local/photos" Enter
Sleep 1s
Type "fsc cp README.md local/photos/" Enter
Sleep 1s
Type "fsc ls local/photos" Enter
Sleep 2s
Type "echo 'Console: http://localhost:9000/flashscribe/console/'" Enter
Sleep 3s
