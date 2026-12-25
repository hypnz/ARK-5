/*
 * Per-game settings profile management for XMBControl
 */

#ifndef XMBCONTROL_GAMEPROFILE_H
#define XMBCONTROL_GAMEPROFILE_H

/* Get the current game ID (NULL if not in game context) */
const char* getCurrentGameId(void);

/* Check if a per-game profile exists for this game ID */
int hasGameProfile(const char* gameid);

/* Save current game-relevant settings as a per-game profile */
int saveGameProfile(const char* gameid);

/* Delete the per-game profile for this game ID */
int deleteGameProfile(const char* gameid);

#endif
