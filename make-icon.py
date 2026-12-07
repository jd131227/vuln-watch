# Draws the Vuln Watch icon (shield + exclamation mark) and saves vuln-shield.ico / .png / -64.png.
# Drawn at 1024 px and downsampled to 256 px for anti-aliasing.
import sys
from PIL import Image, ImageDraw

S = 2                      # supersampling factor
W = 512 * S
img = Image.new("RGBA", (W, W), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

def P(pts):                # scale a list of (x, y) in 512-space
    return [(x * S, y * S) for x, y in pts]
def B(x0, y0, x1, y1):     # scale a box
    return (x0 * S, y0 * S, x1 * S, y1 * S)

# badge: dark disc with a deep-red ring
d.ellipse(B(14, 14, 498, 498), fill=(20, 20, 22, 255))
d.ellipse(B(14, 14, 498, 498), outline=(150, 10, 10, 255), width=12 * S)

# shield
SHIELD = (52, 120, 230, 255)
SHIELD_DARK = (28, 70, 150, 255)
shield = [(256, 92), (392, 136), (392, 268), (372, 330), (332, 384), (290, 416), (256, 436),
          (222, 416), (180, 384), (140, 330), (120, 268), (120, 136)]
d.polygon(P(shield), fill=SHIELD, outline=(220, 228, 240, 255), width=5 * S)
# darker left half for depth
left = [(256, 92), (256, 436), (222, 416), (180, 384), (140, 330), (120, 268), (120, 136)]
d.polygon(P(left), fill=SHIELD_DARK)
d.polygon(P(shield), outline=(220, 228, 240, 255), width=5 * S)

# exclamation mark (warning) with a red accent
d.rounded_rectangle(B(232, 160, 280, 318), radius=22 * S, fill=(255, 255, 255, 255))
d.ellipse(B(228, 338, 284, 394), fill=(255, 255, 255, 255))
d.rounded_rectangle(B(244, 172, 268, 306), radius=12 * S, fill=(230, 60, 60, 255))
d.ellipse(B(240, 350, 272, 382), fill=(230, 60, 60, 255))

base = img.resize((256, 256), Image.LANCZOS)
out = sys.argv[1]
base.save(out + ".png")
base.save(out + ".ico", format="ICO", sizes=[(256, 256), (64, 64), (48, 48), (32, 32), (16, 16)])
img.resize((64, 64), Image.LANCZOS).save(out + "-64.png")
print("wrote", out + ".ico")
