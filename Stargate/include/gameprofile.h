/*
 * Per-game settings profiles for ARK-5
 *
 * Loads game-specific configuration overrides from
 * GAMEPROFILES/<GAMEID>.TXT at game launch time.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#ifndef GAMEPROFILE_H
#define GAMEPROFILE_H

/*
 * Load a per-game settings profile, overriding global se_config fields.
 *
 * Looks for the profile at:
 *   <arkpath>/GAMEPROFILES/<gameid>.TXT
 *
 * File format (same as SETTINGS.TXT but without runlevel):
 *   always, <setting_key>, <on|off>
 *
 * Lines starting with # ; or // are comments.
 * The first field (runlevel) is ignored — all lines apply unconditionally.
 *
 * Returns 0 on success, <0 if no profile found.
 */
int loadGameProfile(const char* gameid);

#endif
