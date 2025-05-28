# Debug Mode

The docker compose file can use a `.env` file in the root directory to disable/enable certain containers or launch them in a debug mode to allow for manual building and/or running of the go binaries. It should be clear that building and running the containers using the docker compose commands without setting any of the environment variables mentioned in this README will result in the default behaviour of building and running the containers.

## Listener Container

### Debug Mode

Set `DEBUG_LISTENER=true` in `.env` file in the rootdirectory. This makes it so that the container doesn't automatically runs the `godocker` executable and instead holds the container open.

You can then connect to the listener container for manual building, running and debugging using:

```
docker exec -it listener bash
```

Once you are in the container you can manually run the `godocker` executable built with `docker compose build` with 
```
./godocker --interface eth0 --subnet 192.168.97.0/24 --ssh-spoof
```

If you want to edit the listener files in the editor of your choice and then build and/or run them you can do so by moving to the `src` directory inside the container.
```
cd src
```
This folder holds the same files as the root directory `app/`, but here the files are mounted as a binding volume so that you can edit them in your editor. 

To make sure that building and running the go executables doesn't mess with the original files and file structure in the mounted volume, there are 2 bash files provided for building and running the code inside the mounted folder. These need to be made executable first.
```
chmod +x debug_build.sh && chmod +x debug_run.sh
```
Afterwards you can execute these bash files to build and run the go executables inside the src folder like:
```
./debug_build.sh
./debug_run.sh
```
These scripts create and run a debug go binary outside the volume mount in order to not store it in the volume.

# Adversary container

## Enabling the Adversary
The adversary container can be disabled by setting `ENABLE_ADVERSARY=false`  in the root `.env` file. This will have the container exit immidiately.

## Manually running the Adversary
To manually execute the attack binary from the container you set `DEBUG_ADVERSARY=true` in the root `.env`. This will, if `ENABLE_ADVERSARY=true` is set, will not execute the `attack` go binary and instead hold the container open. You can then connect to the container with:
```
docker exect -it adversary bash
```
From inside the container you can run `./attack` as many times as you need.