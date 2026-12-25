/*
 * vshgfx.h — Hardware-Accelerated XMB Plugin Drawing API for ARK-5
 *
 * Provides GU-accelerated 2D drawing primitives for XMBControl plugins:
 *   - Filled/outlined rectangles, gradient fills, rounded rects
 *   - Lines, triangles, circles (filled and outlined)
 *   - Text rendering via GU-textured 8x8 bitmap font sprites
 *   - Arbitrary texture/image blitting
 *   - Alpha blending and scissor clipping
 *
 * All drawing is hardware-accelerated through the PSP's Graphics Engine (GE).
 * Functions must be called between vshgfx_begin() and vshgfx_end(), which are
 * invoked automatically by vshgu.c inside the sceDisplaySetFrameBuf hook.
 *
 * Usage from a plugin's draw callback:
 *   void my_draw(void* frame) {
 *       vshgfx_fill_gradient(0, 0, 480, 272, 0xC0000000, ...);
 *       vshgfx_draw_text(10, 10, "Hello PSP!", 0xFFFFFFFF);
 *       vshgfx_fill_rect(10, 30, 200, 20, 0x80FF0000);
 *   }
 */

#ifndef __VSHGFX_H__
#define __VSHGFX_H__

#include <psptypes.h>

/* Screen dimensions */
#define VSHGFX_SCR_W    480
#define VSHGFX_SCR_H    272

/* Font metrics (built-in 8x8 bitmap font) */
#define VSHGFX_CHAR_W   8
#define VSHGFX_CHAR_H   8

/* Font texture dimensions (16x16 grid of 8x8 chars = 128x128) */
#define VSHGFX_FONT_TEX_W  128
#define VSHGFX_FONT_TEX_H  128

/* Maximum segments for circle rendering */
#define VSHGFX_MAX_CIRCLE_SEGS  64
#define VSHGFX_MIN_CIRCLE_SEGS  4

/* Color helper macros (ABGR format for PSP GU) */
#define VSHGFX_RGBA(r, g, b, a) \
    ((u32)(a) << 24 | (u32)(b) << 16 | (u32)(g) << 8 | (u32)(r))
#define VSHGFX_RGB(r, g, b) VSHGFX_RGBA(r, g, b, 0xFF)

/* Common colors (ABGR format) */
#define VSHGFX_WHITE       0xFFFFFFFF
#define VSHGFX_BLACK       0xFF000000
#define VSHGFX_TRANSPARENT 0x00000000
#define VSHGFX_RED         0xFF0000FF
#define VSHGFX_GREEN       0xFF00FF00
#define VSHGFX_BLUE        0xFFFF0000
#define VSHGFX_YELLOW      0xFF00FFFF
#define VSHGFX_CYAN        0xFFFFFF00
#define VSHGFX_MAGENTA     0xFFFF00FF
#define VSHGFX_GRAY50      0xFF808080

/* ================================================================
 * Initialization / Cleanup
 * ================================================================ */

/*
 * Initialize the hardware-accelerated GFX system.
 * Creates the internal font texture for text rendering.
 * Call once at plugin startup (module_start).
 * Returns 0 on success, <0 on failure.
 */
int vshgfx_init(void);

/*
 * Clean up GFX resources (font texture, etc.).
 * Call at plugin shutdown if needed.
 */
void vshgfx_cleanup(void);

/* ================================================================
 * Frame Begin / End (called by vshgu.c)
 * ================================================================ */

/*
 * Begin 2D drawing mode within the current GU display list.
 * Sets up orthographic projection, enables alpha blending,
 * configures 2D transform mode, and resets scissor to full screen.
 * Must be called after sceGuStart() and sceGuDrawBuffer().
 */
void vshgfx_begin(void);

/*
 * End 2D drawing mode.
 * Disables texture mapping and restores state for subsequent
 * 3D rendering (e.g., vshcube_draw).
 */
void vshgfx_end(void);

/* ================================================================
 * Geometric Primitives (GU-accelerated)
 * ================================================================ */

/*
 * Draw a filled rectangle using GU_SPRITES (fastest hardware path).
 * Color is ABGR format with alpha for transparency.
 */
void vshgfx_fill_rect(int x, int y, int w, int h, u32 color);

/*
 * Draw an outlined rectangle (1-pixel border) using GU_LINES.
 */
void vshgfx_draw_rect(int x, int y, int w, int h, u32 color);

/*
 * Draw a filled rectangle with per-corner gradient colors.
 * Uses GU vertex color interpolation (GU_TRIANGLE_STRIP).
 * tl=top-left, tr=top-right, bl=bottom-left, br=bottom-right.
 */
void vshgfx_fill_gradient(int x, int y, int w, int h,
                           u32 tl, u32 tr, u32 bl, u32 br);

/*
 * Draw a filled rounded rectangle with the given corner radius.
 * Decomposes into 3 non-overlapping rects + 4 quarter-circle fans
 * for correct alpha blending. segments controls corner smoothness.
 */
void vshgfx_fill_round_rect(int x, int y, int w, int h,
                              int radius, u32 color, int segments);

/*
 * Draw a line between two points using GU_LINES.
 */
void vshgfx_draw_line(int x0, int y0, int x1, int y1, u32 color);

/*
 * Draw a filled triangle using GU_TRIANGLES.
 */
void vshgfx_fill_tri(int x0, int y0, int x1, int y1,
                      int x2, int y2, u32 color);

/*
 * Draw a filled circle using GU_TRIANGLE_FAN.
 * segments controls quality (4-64, clamped).
 * Higher segments = smoother circle but more vertices.
 */
void vshgfx_fill_circle(int cx, int cy, int radius,
                          u32 color, int segments);

/*
 * Draw a circle outline using GU_LINE_STRIP.
 */
void vshgfx_draw_circle(int cx, int cy, int radius,
                          u32 color, int segments);

/* ================================================================
 * Text Rendering (GU-accelerated via textured sprites)
 * ================================================================ */

/*
 * Draw text at (x, y) using the built-in 8x8 bitmap font.
 * Characters are rendered as GU textured sprites (batched into
 * a single sceGuDrawArray call for efficiency).
 * Supports newline ('\n') for multi-line text.
 * Returns the width of the drawn text in pixels.
 */
int vshgfx_draw_text(int x, int y, const char* text, u32 color);

/*
 * Draw text with integer scaling (1=8px height, 2=16px, 3=24px...).
 * Uses GU sprite hardware scaling (no extra vertices needed).
 * Returns the width of the drawn text in pixels.
 */
int vshgfx_draw_text_scaled(int x, int y, const char* text,
                             u32 color, int scale);

/*
 * Draw text with a shadow effect.
 * Draws shadow_color text at (x+1, y+1), then color text at (x, y).
 */
int vshgfx_draw_text_shadow(int x, int y, const char* text,
                             u32 color, u32 shadow_color);

/*
 * Get the width of a text string in pixels without drawing.
 * Accounts for newlines (returns the width of the longest line).
 */
int vshgfx_text_width(const char* text);

/* ================================================================
 * Texture / Image Drawing (GU-accelerated)
 * ================================================================ */

/*
 * Draw a texture/image region to the screen using GU sprites.
 *
 * pixels: RGBA8888 texture data, must be 16-byte aligned and
 *         dcache-flushed. Dimensions must be power-of-2.
 * tex_w, tex_h: Actual power-of-2 texture dimensions.
 * (sx, sy, sw, sh): Source rectangle in the texture.
 * (dx, dy, dw, dh): Destination rectangle on screen.
 *
 * Hardware handles scaling when source and dest sizes differ.
 */
void vshgfx_draw_texture(int dx, int dy, int dw, int dh,
                          const u32* pixels, int tex_w, int tex_h,
                          int sx, int sy, int sw, int sh);

/* ================================================================
 * Render State Control
 * ================================================================ */

/*
 * Enable or disable alpha blending.
 * Blending is enabled by default after vshgfx_begin().
 * Uses standard SRC_ALPHA / ONE_MINUS_SRC_ALPHA blend mode.
 */
void vshgfx_set_blend(int enable);

/*
 * Set a scissor clipping region. All drawing outside this
 * rectangle is discarded by the GU hardware.
 */
void vshgfx_set_scissor(int x, int y, int w, int h);

/*
 * Reset scissor to full screen (480x272).
 */
void vshgfx_reset_scissor(void);

#endif /* __VSHGFX_H__ */
